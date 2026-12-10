use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use laravel::auth::social::{self, Provider};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use serde_json::{Value, json};

use crate::{AppleConfig, ISSUER, PROVIDER};

/// ES256 JWT used as Apple's client secret. Mint a new one for each token request. The `Debug`
/// output never includes it.
#[derive(Clone)]
pub struct ClientSecret {
    jwt: String,
}

impl fmt::Debug for ClientSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientSecret([redacted])")
    }
}

impl ClientSecret {
    /// Signature algorithm Apple requires for this secret.
    pub const ALG: &'static str = "ES256";

    /// Seconds a secret stays valid. Apple accepts up to six months, but each one signs a single
    /// request made straight away.
    pub const LIFETIME: i64 = 5 * 60;

    /// Signs a client secret with the team's `.p8` key, valid from now for [`LIFETIME`](Self::LIFETIME).
    ///
    /// # Errors
    ///
    /// Fails with [`social::Error::NotConfigured`], and logs why, when an [`AppleConfig`] variable
    /// is empty or the key can't be read or used.
    pub fn mint(config: &AppleConfig) -> Result<Self, social::Error> {
        let not_configured = |reason: String| {
            tracing::warn!("{reason} to log in with Apple");
            social::Error::NotConfigured(Provider::new(PROVIDER))
        };
        let required = [
            &config.client_id,
            &config.team_id,
            &config.key_id,
            &config.private_key,
        ];
        if required.iter().any(|value| value.is_empty()) {
            return Err(not_configured(
                "set APPLE_CLIENT_ID, APPLE_TEAM_ID, APPLE_KEY_ID, and APPLE_PRIVATE_KEY"
                    .to_owned(),
            ));
        }
        let pem = if config.private_key.contains("-----BEGIN") {
            config.private_key.clone()
        } else {
            std::fs::read_to_string(&config.private_key).map_err(|error| {
                not_configured(format!(
                    "set APPLE_PRIVATE_KEY to a readable `.p8` file ({error})"
                ))
            })?
        };
        let rng = SystemRandom::new();
        let key = pem_der(&pem)
            .and_then(|der| {
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &rng).ok()
            })
            .ok_or_else(|| {
                not_configured("set APPLE_PRIVATE_KEY to a Sign in with Apple `.p8` key".to_owned())
            })?;

        let issued_at = laravel::now().timestamp().as_second();
        let header = encode_json(&json!({ "alg": Self::ALG, "kid": config.key_id }));
        let claims = encode_json(&json!({
            "iss": config.team_id,
            "iat": issued_at,
            "exp": issued_at + Self::LIFETIME,
            "aud": ISSUER,
            "sub": config.client_id,
        }));
        let signing_input = format!("{header}.{claims}");
        let signature = key
            .sign(&rng, signing_input.as_bytes())
            .expect("the operating system couldn't provide random bytes");

        Ok(Self {
            jwt: format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature)),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.jwt
    }
}

/// The DER inside a PEM block, however its lines are broken.
fn pem_der(pem: &str) -> Option<Vec<u8>> {
    let body: String = pem.split("-----").nth(2)?.split_whitespace().collect();
    STANDARD.decode(body).ok()
}

fn encode_json(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(value.to_string())
}

/// Checks against Apple itself, which `.github/workflows/apple-live.yml` runs weekly.
#[cfg(test)]
mod live {
    use laravel::Application;
    use laravel::auth::social::Driver;
    use laravel::http::client;

    use super::*;
    use crate::{Apple, AppleServiceProvider};

    #[tokio::test]
    #[ignore = "calls Apple with the APPLE_* variables"]
    async fn apple_accepts_the_client_secret() {
        // The application reads the `APPLE_*` variables from the environment.
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_providers(|providers| {
                providers.add(AppleServiceProvider);
            })
            .create()
            .scope(async || {
                let config = laravel::config();
                let apple = config.section::<AppleConfig>();
                let key = &apple.private_key;
                let secret = ClientSecret::mint(apple).unwrap_or_else(|_| {
                    panic!(
                        "the APPLE_* variables don't sign a client secret. APPLE_PRIVATE_KEY is a \
                         PEM block: {}, with literal `\\n`s: {}",
                        key.contains("-----BEGIN PRIVATE KEY-----"),
                        key.contains("\\n"),
                    )
                });

                // Apple looks a code up before it checks the client, so a made-up code gets
                // `invalid_grant` whatever the secret. This grant, from Apple's TN3159, checks the
                // client first and answers `invalid_client` when the secret, or an ID it's signed
                // for, is wrong.
                let response = client::post(Apple.token_url())
                    .accept_json()
                    .form([
                        ("client_id", apple.client_id.as_str()),
                        ("client_secret", secret.as_str()),
                        ("grant_type", "client_credentials"),
                        ("scope", "user.migration"),
                    ])
                    .await
                    .unwrap();
                let body: Value = response.json().unwrap_or_default();

                let id = |value: &str| {
                    value.len() == 10
                        && value
                            .bytes()
                            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
                };
                // The body holds an access token on success, so only its error is printed.
                assert!(
                    response.successful() && body["access_token"].is_string(),
                    "Apple answered HTTP {} with error {} ({})\nAPPLE_TEAM_ID is 10 capitals and \
                     digits: {}\nAPPLE_KEY_ID is 10 capitals and digits: {}\nAPPLE_CLIENT_ID is \
                     reverse-DNS without the Team ID: {}",
                    response.status().as_u16(),
                    body["error"],
                    body["error_description"],
                    id(&apple.team_id),
                    id(&apple.key_id),
                    apple.client_id.contains('.') && !apple.client_id.starts_with(&apple.team_id),
                );
            })
            .await;
    }
}

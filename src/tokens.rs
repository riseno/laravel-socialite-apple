use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::auth::social::{self, Driver};
use laravel::http::client;
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use serde::Deserialize;
use serde_json::Value;
use subtle::ConstantTimeEq;

use crate::{Apple, AppleConfig, ClientSecret, ISSUER, provider_error};

/// Apple's token endpoint's response.
#[derive(Deserialize)]
pub(crate) struct TokenResponse {
    pub(crate) access_token: String,
    pub(crate) refresh_token: Option<String>,
    pub(crate) expires_in: Option<i64>,
    pub(crate) id_token: String,
}

/// Exchanges the callback's code for Apple's tokens.
pub(crate) async fn exchange(
    apple: &AppleConfig,
    code: &str,
) -> Result<TokenResponse, social::Error> {
    let secret = ClientSecret::mint(apple)?;
    let response = client::post(Apple.token_url())
        .accept_json()
        .form([
            ("client_id", apple.client_id.as_str()),
            ("client_secret", secret.as_str()),
            ("code", code),
            ("grant_type", "authorization_code"),
            ("redirect_uri", &apple.callback_url()),
        ])
        .await
        .map_err(|error| {
            provider_error(format!("couldn't reach Apple's token endpoint: {error}"))
        })?;
    if !response.successful() {
        return Err(provider_error(format!(
            "Apple refused the token exchange with HTTP {}: {}",
            response.status().as_u16(),
            response.text()
        )));
    }

    response
        .json()
        .map_err(|error| provider_error(format!("Apple's token response is invalid: {error}")))
}

/// Apple's ID token signing keys.
#[derive(Deserialize)]
struct Keys {
    keys: Vec<Key>,
}

impl Keys {
    async fn fetch() -> Result<Self, social::Error> {
        client::get(format!("{ISSUER}/auth/keys"))
            .accept_json()
            .ensure_successful()
            .await
            .and_then(|response| response.json())
            .map_err(|error| provider_error(format!("couldn't fetch Apple's keys: {error}")))
    }
}

#[derive(Deserialize)]
struct Key {
    kid: String,
    #[serde(default)]
    n: String,
    #[serde(default)]
    e: String,
}

impl Key {
    /// The RSA public key, or `None` when its parts aren't base64url.
    fn rsa(&self) -> Option<RsaPublicKeyComponents<Vec<u8>>> {
        Some(RsaPublicKeyComponents {
            n: URL_SAFE_NO_PAD.decode(&self.n).ok()?,
            e: URL_SAFE_NO_PAD.decode(&self.e).ok()?,
        })
    }
}

/// The claims of Apple's ID token, once its signature and claims check out.
pub(crate) async fn verify(
    id_token: &str,
    client_id: &str,
    nonce: &str,
) -> Result<Value, social::Error> {
    let invalid = || provider_error("Apple's ID token is invalid");
    let (signed, signature) = id_token.rsplit_once('.').ok_or_else(invalid)?;
    let (header, payload) = signed.split_once('.').ok_or_else(invalid)?;
    let header = decode_json(header).ok_or_else(invalid)?;
    if header["alg"] != "RS256" {
        return Err(untrusted("alg", &header["alg"]));
    }

    // ponytail: fetches Apple's keys on every login; cache them by `kid` if logins get frequent.
    let keys = Keys::fetch().await?;
    let key = keys
        .keys
        .iter()
        .find(|key| header["kid"] == key.kid)
        .ok_or_else(|| untrusted("kid", &header["kid"]))?;
    let signature = URL_SAFE_NO_PAD.decode(signature).map_err(|_| invalid())?;
    key.rsa()
        .ok_or_else(invalid)?
        .verify(&RSA_PKCS1_2048_8192_SHA256, signed.as_bytes(), &signature)
        .map_err(|_| invalid())?;

    let claims = decode_json(payload).ok_or_else(invalid)?;
    if claims["iss"] != ISSUER {
        return Err(untrusted("iss", &claims["iss"]));
    }
    if claims["aud"] != client_id {
        return Err(untrusted("aud", &claims["aud"]));
    }
    let now = laravel::now().timestamp().as_second();
    if claims["exp"].as_i64().is_none_or(|expires| expires <= now) {
        return Err(untrusted("exp", &claims["exp"]));
    }
    // A token minted for another login came from a code this browser's login didn't ask for.
    let ours = claims["nonce"]
        .as_str()
        .is_some_and(|claimed| bool::from(claimed.as_bytes().ct_eq(nonce.as_bytes())));
    if !ours {
        return Err(social::Error::InvalidState);
    }

    Ok(claims)
}

fn decode_json(part: &str) -> Option<Value> {
    let json = URL_SAFE_NO_PAD.decode(part).ok()?;
    serde_json::from_slice(&json).ok().filter(Value::is_object)
}

fn untrusted(claim: &str, value: &Value) -> social::Error {
    provider_error(format!(
        "Apple's ID token has an unexpected `{claim}`: {value}"
    ))
}

/// Checks against Apple itself, which `.github/workflows/apple-live.yml` runs weekly.
#[cfg(test)]
mod live {
    use laravel::Application;

    use super::*;

    #[tokio::test]
    #[ignore = "fetches Apple's keys"]
    async fn apples_keys_parse() {
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .create()
            .scope(async || {
                let keys = Keys::fetch().await.unwrap();

                assert!(!keys.keys.is_empty(), "Apple published no keys");
                for key in &keys.keys {
                    let rsa = key
                        .rsa()
                        .unwrap_or_else(|| panic!("key {} isn't base64url", key.kid));
                    assert!(
                        (256..=1024).contains(&rsa.n.len()) && !rsa.e.is_empty(),
                        "key {} isn't an RSA key that RS256 verifies with",
                        key.kid
                    );
                }
            })
            .await;
    }
}

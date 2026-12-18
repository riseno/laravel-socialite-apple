use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::auth::social::{self, Driver, Email, Provider, Token};
use laravel::http::client::{Client, Response, reqwest};
use laravel::time::{SignedDuration, ToSpan};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use serde::Deserialize;
use serde_json::Value;
use subtle::ConstantTimeEq;
use url::Url;

use crate::{
    Apple, AppleConfig, AppleNativeConfig, ClientSecret, ISSUER, Identity, PROVIDER,
    http::login::flag, provider_error, reported_error,
};

fn client() -> Client {
    Client::new()
        .configure_transport(|transport| {
            transport
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
        })
        .timeout(10.seconds())
}

/// The configured client that obtained the grant.
#[derive(Clone, Copy, Debug)]
pub enum AppleClient {
    /// The Services ID in `APPLE_CLIENT_ID`.
    Web,
    /// The app's bundle ID in `APPLE_BUNDLE_ID`.
    Ios,
}

impl AppleClient {
    fn config(self) -> Result<AppleConfig, social::Error> {
        let config = laravel::config();
        let mut apple = config.section::<AppleConfig>().clone();
        if let Self::Ios = self {
            let bundle = &config.section::<AppleNativeConfig>().bundle_id;
            if bundle.trim().is_empty() {
                return Err(social::Error::NotConfigured(Provider::new(PROVIDER)));
            }
            apple.client_id.clone_from(bundle);
        }
        Ok(apple)
    }
}

/// A single token obtained from the exchange for the issuing [`AppleClient`].
pub enum RevocationToken<'a> {
    Refresh(&'a str),
    Access(&'a str),
}

impl std::fmt::Debug for RevocationToken<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RevocationToken([redacted])")
    }
}

/// Revoke one grant using its original client. The caller decides when revocation is
/// appropriate and owns any token storage. Before calling, check that the recorded
/// issuing client ID still matches the selected client's configuration. If it has
/// changed, skip revocation. This never changes an application session.
///
/// # Errors
///
/// Only HTTP 200 confirms revocation. An error leaves the outcome unconfirmed. There is
/// no automatic retry, token substitution or fallback to a different client.
pub async fn revoke(
    issuing_client: AppleClient,
    token: RevocationToken<'_>,
) -> Result<(), social::Error> {
    let (token, hint) = match token {
        RevocationToken::Refresh(value) => (value, "refresh_token"),
        RevocationToken::Access(value) => (value, "access_token"),
    };
    require(&[token])?;
    let apple = issuing_client.config()?;
    let secret = ClientSecret::mint(&apple)?;
    let response = client()
        .post(format!("{ISSUER}/auth/revoke"))
        .form([
            ("client_id", apple.client_id.as_str()),
            ("client_secret", secret.as_str()),
            ("token", token),
            ("token_type_hint", hint),
        ])
        .await
        .map_err(|_| provider_error("Could not reach Apple's revocation endpoint"))?;
    if response.status().as_u16() != 200 {
        return Err(refusal("Apple did not confirm revocation", &response));
    }
    Ok(())
}

/// Exchange a single web code after the caller validates and consumes the original login.
///
/// The caller must match the launch state, Services ID, exact HTTPS callback and original
/// server-generated nonce. Set `APPLE_REDIRECT_URI` to the registered absolute HTTPS URL
/// in canonical form, without credentials, a fragment or the default `:443` port.
/// This function does not read a browser cookie or validate state.
///
/// # Errors
///
/// Returns an error on invalid configuration, a failed exchange or an unverified identity.
pub async fn exchange_web_code(
    code: &str,
    expected_nonce: &str,
) -> Result<Identity, social::Error> {
    let config = laravel::config();
    let apple = config.section::<AppleConfig>();
    let redirect = apple
        .redirect_uri
        .as_deref()
        .filter(|uri| {
            uri.starts_with("https://")
                && !uri.contains(['\\', ' ', '\n', '\r', '\t'])
                && Url::parse(uri).is_ok_and(|url| {
                    url.has_host()
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.fragment().is_none()
                        && url.as_str() == *uri
                })
        })
        .ok_or_else(|| social::Error::NotConfigured(Provider::new(PROVIDER)))?;
    verified_web(apple, redirect, code, expected_nonce).await
}

pub(crate) async fn verified_web(
    apple: &AppleConfig,
    redirect: &str,
    code: &str,
    nonce: &str,
) -> Result<Identity, social::Error> {
    require(&[code, nonce, redirect])?;
    let secret = ClientSecret::mint(apple)?;
    let http = client();
    let tokens = exchange(&http, apple, &secret, code, Some(redirect)).await?;
    let claims = verify(&http, &tokens.id_token, &apple.client_id, nonce).await?;
    Ok(profile(claims, tokens))
}

/// Verify an iOS identity token and exchange its single-use authorization code.
///
/// Supply the exact nonce from the server's original attempt. The app's bundle ID
/// comes from `APPLE_BUNDLE_ID`.
/// Both signed ID tokens must identify the same person for that bundle and nonce.
///
/// # Errors
///
/// Rejects missing credentials, failed exchanges and unverified or inconsistent proofs.
pub async fn native_user(
    identity_token: &str,
    authorization_code: &str,
    expected_nonce: &str,
) -> Result<Identity, social::Error> {
    require(&[identity_token, authorization_code, expected_nonce])?;
    let apple = AppleClient::Ios.config()?;
    let secret = ClientSecret::mint(&apple)?;
    let http = client();
    let original = verify(&http, identity_token, &apple.client_id, expected_nonce).await?;
    let tokens = exchange(&http, &apple, &secret, authorization_code, None).await?;
    let exchanged = verify(&http, &tokens.id_token, &apple.client_id, expected_nonce).await?;
    if original["sub"] != exchanged["sub"] || !current(&original) {
        return Err(social::Error::InvalidState);
    }
    let has_email = |claims: &Value| {
        claims["email"]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty())
    };
    let claims = if !has_email(&exchanged) && has_email(&original) {
        original
    } else {
        exchanged
    };
    Ok(profile(claims, tokens))
}

fn require(values: &[&str]) -> Result<(), social::Error> {
    if values.iter().any(|value| value.trim().is_empty()) {
        return Err(social::Error::InvalidState);
    }
    Ok(())
}

fn refusal(message: &str, response: &Response) -> social::Error {
    #[derive(Deserialize)]
    struct ErrorResponse {
        error: String,
    }

    // Serde also accepts positional arrays for structs. Apple sends a JSON object.
    if let Ok(body) = std::str::from_utf8(response.bytes())
        && body.trim_ascii_start().starts_with('{')
        && let Ok(reply) = serde_json::from_str::<ErrorResponse>(body)
    {
        return reported_error(message, &reply.error);
    }
    provider_error(message)
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: Option<String>,
    expires_in: Option<i64>,
    id_token: String,
}

async fn exchange(
    http: &Client,
    apple: &AppleConfig,
    secret: &ClientSecret,
    code: &str,
    redirect: Option<&str>,
) -> Result<TokenResponse, social::Error> {
    let mut form = vec![
        ("client_id", apple.client_id.as_str()),
        ("client_secret", secret.as_str()),
        ("code", code),
        ("grant_type", "authorization_code"),
    ];
    if let Some(uri) = redirect {
        form.push(("redirect_uri", uri));
    }
    let response = http
        .post(Apple.token_url())
        .accept_json()
        .form(form)
        .await
        .map_err(|_| provider_error("Could not reach Apple's token endpoint"))?;
    if response.status().as_u16() != 200 {
        return Err(refusal("Apple refused the token exchange", &response));
    }
    let mut tokens: TokenResponse = response
        .json()
        .map_err(|_| provider_error("Invalid token response from Apple"))?;
    if tokens.access_token.trim().is_empty() || tokens.id_token.trim().is_empty() {
        return Err(provider_error("Incomplete token response from Apple"));
    }
    tokens.refresh_token = tokens
        .refresh_token
        .filter(|value| !value.trim().is_empty());
    Ok(tokens)
}

fn profile(claims: Value, tokens: TokenResponse) -> Identity {
    let id = claims["sub"].as_str().expect("verified subject").to_owned();
    let email = claims["email"]
        .as_str()
        .filter(|address| !address.trim().is_empty())
        .map(|address| Email {
            address: address.to_owned(),
            verified: flag(&claims["email_verified"]),
        });
    let expires_at = tokens.expires_in.and_then(|seconds| {
        laravel::now()
            .timestamp()
            .checked_add(SignedDuration::from_secs(seconds))
            .ok()
    });

    social::User {
        provider: Provider::new(PROVIDER),
        id,
        name: None,
        nickname: None,
        email,
        avatar: None,
        token: Token {
            access: tokens.access_token,
            refresh: tokens.refresh_token,
            expires_at,
            scopes: Vec::new(),
        },
        raw: claims,
    }
}

/// Apple's ID token signing keys.
#[derive(Deserialize)]
struct Keys {
    keys: Vec<Key>,
}

impl Keys {
    async fn fetch(http: &Client) -> Result<Self, social::Error> {
        http.get(format!("{ISSUER}/auth/keys"))
            .accept_json()
            .ensure_successful()
            .await
            .and_then(|response| response.json())
            .map_err(|_| provider_error("Could not fetch Apple's keys"))
    }
}

#[derive(Deserialize)]
struct Key {
    kty: String,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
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
async fn verify(
    http: &Client,
    id_token: &str,
    client_id: &str,
    nonce: &str,
) -> Result<Value, social::Error> {
    let invalid = || provider_error("Apple's ID token is invalid");
    let (signed, signature) = id_token.rsplit_once('.').ok_or_else(invalid)?;
    let (header, payload) = signed.split_once('.').ok_or_else(invalid)?;
    let header = decode_json(header).ok_or_else(invalid)?;
    if header["alg"] != "RS256" {
        return Err(invalid());
    }
    let kid = header["kid"]
        .as_str()
        .filter(|kid| !kid.trim().is_empty())
        .ok_or_else(invalid)?;
    let signature = URL_SAFE_NO_PAD.decode(signature).map_err(|_| invalid())?;
    let keys = Keys::fetch(http).await?;
    let mut matching = keys.keys.iter().filter(|key| key.kid == kid);
    let key = matching.next().ok_or_else(invalid)?;
    if matching.next().is_some()
        || key.kty != "RSA"
        || key.alg.as_deref().is_some_and(|alg| alg != "RS256")
        || key.usage.as_deref().is_some_and(|usage| usage != "sig")
    {
        return Err(invalid());
    }
    key.rsa()
        .ok_or_else(invalid)?
        .verify(&RSA_PKCS1_2048_8192_SHA256, signed.as_bytes(), &signature)
        .map_err(|_| invalid())?;

    let claims = decode_json(payload).ok_or_else(invalid)?;
    if claims["iss"] != ISSUER
        || claims["aud"] != client_id
        || !current(&claims)
        || claims["sub"]
            .as_str()
            .is_none_or(|sub| sub.trim().is_empty())
    {
        return Err(invalid());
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

fn current(claims: &Value) -> bool {
    claims["exp"]
        .as_i64()
        .is_some_and(|expires| expires > laravel::now().timestamp().as_second())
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
                let keys = Keys::fetch(&client()).await.unwrap();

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

#[cfg(test)]
mod transport {
    use laravel::Application;
    use laravel::time::ToSpan;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio::time::{Duration, timeout};

    // HTTP fakes bypass the transport. Check its redirect and retry policy on a real socket.
    #[tokio::test]
    async fn no_redirects_or_replays_on_redirect_or_timeout() {
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .create()
            .scope(async || {
                for path in ["keys", "token"] {
                    for delay in [false, true] {
                        check(path, delay).await;
                    }
                }
            })
            .await;
    }

    async fn check(path: &str, delay: bool) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/auth/{path}", listener.local_addr().unwrap());
        let client = super::client().timeout(300.milliseconds());
        let request = if path == "keys" {
            client.get(url)
        } else {
            client.post(url).form([("test", "synthetic")])
        };
        let respond = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut line = String::new();
            BufReader::new(&mut stream)
                .read_line(&mut line)
                .await
                .unwrap();
            let method = if path == "keys" { "GET" } else { "POST" };
            assert!(line.starts_with(&format!("{method} /auth/{path} ")));
            if !delay {
                stream.write_all(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /follow\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            }
            stream
        };
        let (response, _connection) = timeout(Duration::from_secs(3), async {
            tokio::join!(async { request.ensure_successful().await }, respond)
        })
        .await
        .unwrap();
        let Err(error) = response else {
            panic!("unexpected success")
        };
        assert_eq!(error.is_timeout(), delay);
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    }
}

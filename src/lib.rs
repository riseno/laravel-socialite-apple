//! Sign in with Apple on Laravel Rust's social login.
//!
//! [`Apple`] is a [`Driver`](laravel::auth::social::Driver) registered as `apple` by
//! [`AppleServiceProvider`]. Apple's login doesn't fit `social::redirect` and `social::user`: it
//! posts the callback as a cross-site form, authenticates each token request with a freshly
//! signed ES256 JWT ([`ClientSecret`]), and binds the ID token to a `nonce`. So [`redirect`]
//! starts the login, and [`callback`] finishes it with the [`Identity`] the session login
//! consumes, which is [`social::User`](laravel::auth::social::User).

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use laravel::auth::social::{self, Driver, Email, Profile, Provider, Token, Tokens};
use laravel::config::{Config, Env, Section};
use laravel::container::Registrar;
use laravel::cookie::{Cookie, SameSite};
use laravel::foundation::ServiceProvider;
use laravel::http::{Method, Next, Redirect, Request, Response, client};
use laravel::session::Session;
use laravel::time::{SignedDuration, ToSpan};
use laravel::validation::ValidRequest;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, RSA_PKCS1_2048_8192_SHA256,
    RsaPublicKeyComponents,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use url::{Position, Url};

/// Provider name, and the prefix of the `APPLE_*` variables.
pub const PROVIDER: &str = "apple";

/// The cookie that carries a login's state, nonce, and intended page through Apple's cross-site
/// POST.
pub const COOKIE: &str = "apple_login";

/// The session key that `Redirect::intended` reads. The framework doesn't export it.
const INTENDED: &str = "url.intended";

/// Apple's issuer, which is also the client secret's audience.
const ISSUER: &str = "https://appleid.apple.com";

/// Sign in with Apple. Register it with [`AppleServiceProvider`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Apple;

impl Driver for Apple {
    fn authorize_url(&self) -> String {
        format!("{ISSUER}/auth/authorize")
    }

    fn token_url(&self) -> String {
        format!("{ISSUER}/auth/token")
    }

    fn scopes(&self) -> &[&str] {
        &["name", "email"]
    }

    async fn user(&self, _tokens: &Tokens<'_>) -> Result<Profile, social::Error> {
        // `social::user` reads a GET callback and sends a fixed client secret; Apple needs neither.
        Err(social::Error::Provider(
            "Sign in with Apple finishes in `laravel_socialite_apple::callback`, not `social::user`".to_owned(),
        ))
    }
}

/// The Services ID, its callback URL, and the key that signs the client secret.
///
/// The client ID and callback URL read the variables a built-in provider's client reads. Apple has
/// no `APPLE_CLIENT_SECRET`: [`ClientSecret::mint`] signs one with the team's key instead.
#[derive(Clone, Section)]
pub struct AppleConfig {
    /// The Services ID.
    #[env("APPLE_CLIENT_ID", default = "")]
    pub client_id: String,
    /// The callback URL registered for the Services ID. A path is relative to the application's
    /// URL. When it's `None`, the callback URL is `/auth/apple/callback`.
    #[env("APPLE_REDIRECT_URI")]
    pub redirect_uri: Option<String>,
    #[env("APPLE_TEAM_ID", default = "")]
    pub team_id: String,
    #[env("APPLE_KEY_ID", default = "")]
    pub key_id: String,
    /// The `.p8` key's PEM contents, or the path of the `.p8` file.
    #[env("APPLE_PRIVATE_KEY", default = "")]
    pub private_key: String,
}

impl AppleConfig {
    fn callback_url(&self) -> String {
        laravel::url::to(
            self.redirect_uri
                .as_deref()
                .unwrap_or("/auth/apple/callback"),
        )
    }

    fn callback_path(&self) -> Option<String> {
        Url::parse(&self.callback_url())
            .ok()
            .map(|url| url.path().to_owned())
    }
}

impl fmt::Debug for AppleConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppleConfig")
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("team_id", &self.team_id)
            .field("key_id", &self.key_id)
            .field("private_key", &"[redacted]")
            .finish()
    }
}

/// Registers [`Apple`] under [`PROVIDER`], and adds [`forget_login`] to the `web` group.
#[derive(Debug, Clone, Copy, Default)]
pub struct AppleServiceProvider;

impl ServiceProvider for AppleServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.social().extend(PROVIDER, |_config| Apple);
        app.middleware().web(|web| {
            web.append(forget_login);
        });
    }
}

/// What [`COOKIE`] carries from [`redirect`] to [`callback`].
#[derive(Serialize, Deserialize)]
struct Login {
    state: String,
    nonce: String,
    /// The page `Redirect::intended` would have returned to in the session that started the login.
    intended: Option<String>,
}

/// Sends the user to Apple to log in, asking for their name and email address.
///
/// Apple posts its answer to the callback URL as a form from another site, and the browser leaves
/// the `SameSite=Lax` session cookie off that POST. So the login's state and nonce, and the page
/// `Redirect::intended` would return to, travel in [`COOKIE`] instead: `SameSite=None` and
/// `Secure` so the POST carries it, encrypted by the `web` group, and gone after 15 minutes.
///
/// # Errors
///
/// Fails with [`social::Error::NotConfigured`] until every [`AppleConfig`] variable is set and the
/// key can sign a client secret.
pub async fn redirect(session: Session) -> laravel::Result<Redirect> {
    let config = laravel::config();
    let apple = config.section::<AppleConfig>();
    // Find a broken key now rather than after the user has signed in at Apple.
    ClientSecret::mint(apple)?;

    let login = Login {
        state: laravel::str::random(40),
        nonce: laravel::str::random(40),
        intended: session.get(INTENDED),
    };
    let cookie = Cookie::new(
        COOKIE,
        serde_json::to_string(&login).expect("a login serializes"),
    )
    .max_age(15.minutes())
    .same_site(SameSite::None)
    .secure(true);
    let redirect_uri = apple.callback_url();
    tracing::debug!(
        redirect_uri,
        intended = login.intended.as_deref(),
        "Sending the user to Apple to log in"
    );

    Ok(Redirect::to(Apple.authorize_url())
        .with_query([
            ("client_id", apple.client_id.as_str()),
            ("redirect_uri", &redirect_uri),
            ("response_type", "code"),
            ("scope", &Apple.scopes().join(" ")),
            // Apple requires a form POST whenever scopes are requested.
            ("response_mode", "form_post"),
            ("state", &login.state),
            ("nonce", &login.nonce),
        ])
        .with_cookie(cookie))
}

/// Apple's cross-site `application/x-www-form-urlencoded` callback body.
///
/// The person is not logged in yet, and the POST comes from Apple, so anyone may submit it.
#[laravel::input]
#[validate(anyone)]
pub struct Callback {
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
    /// Not used: [`callback`] verifies the ID token that the code is exchanged for instead.
    #[serde(default)]
    pub id_token: Option<String>,
    /// JSON string Apple sends only on the first authorization.
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

impl Callback {
    /// The authorization code, or why Apple didn't send one.
    fn code(&self) -> Result<&str, social::Error> {
        match (&self.error, &self.code) {
            (Some(error), _) if error == "user_cancelled_authorize" => Err(social::Error::Denied),
            (Some(error), _) => Err(social::Error::Provider(format!(
                "Apple returned `{error}` to the callback"
            ))),
            (None, Some(code)) => Ok(code),
            (None, None) => Err(social::Error::InvalidState),
        }
    }

    /// The name from the `user` JSON, which Apple posts on the first authorization only.
    fn name(&self) -> Option<String> {
        let user: Value = serde_json::from_str(self.user.as_deref()?).ok()?;
        let name = ["firstName", "lastName"]
            .map(|part| user["name"][part].as_str().unwrap_or_default().trim())
            .join(" ");
        let name = name.trim();

        (!name.is_empty()).then(|| name.to_owned())
    }
}

/// Finishes the login that [`redirect`] started, from the form Apple posts, and returns the user
/// for the session login.
///
/// The posted `state` must match [`COOKIE`]. The code is then exchanged with a fresh
/// [`ClientSecret`], and the ID token Apple returns is checked: its RS256 signature against
/// Apple's keys, and its issuer, audience, expiry, and nonce. The name is only there on the user's
/// first authorization, so store it then.
///
/// The session is a new one, since the POST didn't carry the old session's cookie, so `callback`
/// puts the old session's intended page back into it when that page is on this site. Then
/// `Redirect::intended` works after `auth.login` as it does for other logins. [`forget_login`]
/// expires [`COOKIE`] on the response.
///
/// # Errors
///
/// Fails with [`social::Error::Denied`] when the user cancelled at Apple,
/// [`social::Error::InvalidState`] when the form doesn't belong to a login this browser started,
/// [`social::Error::NotConfigured`] as [`redirect`] does, and [`social::Error::Provider`] when
/// Apple reports an error or its response fails verification.
pub async fn callback(input: ValidRequest<Callback>) -> Result<Identity, social::Error> {
    let (form, request) = input.into_parts();
    let login = request
        .cookie(COOKIE)
        .and_then(|login| serde_json::from_str::<Login>(&login).ok());
    tracing::debug!(login_cookie = login.is_some(), "Apple posted the callback");
    let intended = login
        .as_ref()
        .and_then(|login| same_origin_path(login.intended.as_deref()?, &laravel::url::to("/")));
    if let (Some(path), Ok(session)) = (intended, request.session()) {
        session.put(INTENDED, path);
    }

    let code = form
        .code()
        .inspect_err(|error| tracing::debug!("Apple posted no code: {error}"))?;
    let nonce = login
        .filter(|login| {
            form.state
                .as_deref()
                .is_some_and(|posted| bool::from(posted.as_bytes().ct_eq(login.state.as_bytes())))
        })
        .ok_or(social::Error::InvalidState)?
        .nonce;
    tracing::debug!("The posted state matches the login cookie");

    let config = laravel::config();
    let apple = config.section::<AppleConfig>();
    let tokens = exchange(apple, code).await?;
    tracing::debug!("Exchanged the code for Apple's tokens");
    let claims = verify(&tokens.id_token, &apple.client_id, &nonce).await?;

    let id = claims["sub"]
        .as_str()
        .filter(|sub| !sub.is_empty())
        .ok_or_else(|| provider_error("Apple's ID token has no `sub`"))?
        .to_owned();
    tracing::debug!(sub = id, "Verified Apple's ID token");
    let email = claims["email"]
        .as_str()
        .filter(|address| !address.is_empty())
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

    Ok(social::User {
        provider: Provider::new(PROVIDER),
        id,
        name: form.name(),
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
    })
}

/// Expires [`COOKIE`] on the response to Apple's callback, whether the login worked or not, so a
/// login's state and nonce are used once. [`AppleServiceProvider`] adds it to the `web` group.
#[laravel::http::middleware]
pub async fn forget_login(apple: Section<AppleConfig>, request: Request, next: Next) -> Response {
    let callback = *request.method() == Method::POST
        && request.cookie(COOKIE).is_some()
        && apple.callback_path().as_deref() == Some(request.path());
    let response = next.run(request).await;

    if callback {
        tracing::debug!("Expired the login cookie");
        response.without_cookie(COOKIE)
    } else {
        response
    }
}

/// `url` as a path, query, and fragment when it's on `origin`'s site, or `None`, so the intended
/// page can't send the user elsewhere. The URL parser reads `//host`, backslashes, and tabs as a
/// browser would.
fn same_origin_path(url: &str, origin: &str) -> Option<String> {
    let base = Url::parse(origin).ok()?;
    let url = base.join(url).ok()?;

    (url.origin() == base.origin()).then(|| url[Position::BeforePath..].to_owned())
}

/// Whether the user shared an Apple private relay address rather than their own.
/// [`social::User`] has no field for it, so this reads the `is_private_email` claim in `raw`.
pub fn is_private_email(identity: &Identity) -> bool {
    flag(&identity.raw["is_private_email"])
}

/// Apple's token endpoint's response.
#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: Option<String>,
    expires_in: Option<i64>,
    id_token: String,
}

/// Exchanges the callback's code for Apple's tokens.
async fn exchange(apple: &AppleConfig, code: &str) -> Result<TokenResponse, social::Error> {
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
async fn verify(id_token: &str, client_id: &str, nonce: &str) -> Result<Value, social::Error> {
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

/// The Apple user, as the social profile `Auth::login` is already built around.
pub type Identity = social::User;

/// Apple sends `email_verified` and `is_private_email` as either `true` or `"true"`.
fn flag(claim: &Value) -> bool {
    *claim == true || *claim == "true"
}

/// The DER inside a PEM block, however its lines are broken.
fn pem_der(pem: &str) -> Option<Vec<u8>> {
    let body: String = pem.split("-----").nth(2)?.split_whitespace().collect();
    STANDARD.decode(body).ok()
}

fn encode_json(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(value.to_string())
}

fn decode_json(part: &str) -> Option<Value> {
    let json = URL_SAFE_NO_PAD.decode(part).ok()?;
    serde_json::from_slice(&json).ok().filter(Value::is_object)
}

fn provider_error(message: impl Into<String>) -> social::Error {
    social::Error::Provider(message.into())
}

fn untrusted(claim: &str, value: &Value) -> social::Error {
    provider_error(format!(
        "Apple's ID token has an unexpected `{claim}`: {value}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(body: &str) -> Callback {
        serde_urlencoded::from_str(body).expect("the form should parse")
    }

    #[test]
    fn the_first_authorization_posts_the_name() {
        let callback = form(concat!(
            "state=abc&code=c0de&id_token=eyJ.eyJ.sig",
            r#"&user={"name":{"firstName":"Ada","lastName":"Lovelace"},"email":"ada@privaterelay.appleid.com"}"#,
        ));

        assert_eq!(callback.state.as_deref(), Some("abc"));
        assert_eq!(callback.code().unwrap(), "c0de");
        assert_eq!(callback.name().as_deref(), Some("Ada Lovelace"));
    }

    #[test]
    fn later_authorizations_post_no_name() {
        let callback = form("state=abc&code=c0de&id_token=eyJ.eyJ.sig");

        assert_eq!(callback.code().unwrap(), "c0de");
        assert_eq!(callback.name(), None);
        assert_eq!(
            form(r#"user={"name":{"lastName":" Lovelace "}}"#)
                .name()
                .as_deref(),
            Some("Lovelace")
        );
        assert_eq!(form(r#"user={"email":"ada@example.com"}"#).name(), None);
        assert_eq!(form("user=not-json").name(), None);
    }

    #[test]
    fn errors_are_typed() {
        assert!(matches!(
            form("state=abc&error=user_cancelled_authorize").code(),
            Err(social::Error::Denied)
        ));
        assert!(matches!(
            form("state=abc&error=server_error").code(),
            Err(social::Error::Provider(message)) if message.contains("server_error")
        ));
        assert!(matches!(
            form("state=abc").code(),
            Err(social::Error::InvalidState)
        ));
    }

    #[test]
    fn only_pages_on_this_site_are_intended() {
        let origin = "http://localhost/";
        let path = |url| same_origin_path(url, origin);

        assert_eq!(
            path("http://localhost/billing?tab=invoices").as_deref(),
            Some("/billing?tab=invoices")
        );
        assert_eq!(path("/billing#plans").as_deref(), Some("/billing#plans"));
        for elsewhere in [
            "https://evil.example/phish",
            "https://localhost/billing",
            "http://localhost.evil.example/",
            "//evil.example/phish",
            "/\\evil.example/phish",
            "/\t/evil.example/phish",
            "javascript:alert(1)",
        ] {
            assert_eq!(path(elsewhere), None, "{elsewhere}");
        }
    }

    #[test]
    fn flags_are_strings_or_booleans() {
        assert!(flag(&json!(true)));
        assert!(flag(&json!("true")));
        assert!(!flag(&json!(false)));
        assert!(!flag(&json!("false")));
        assert!(!flag(&Value::Null));
    }

    /// CI builds the example app, so the code the README tells developers to copy compiles.
    #[test]
    fn the_readme_code_is_the_example_apps() {
        let example: Vec<&str> = include_str!("../examples/apple-login/main.rs")
            .lines()
            .map(str::trim)
            .collect();

        for block in include_str!("../README.md").split("```rust\n").skip(1) {
            let block = block.split_once("```").expect("the block ends").0;
            let lines: Vec<&str> = block.lines().map(str::trim).collect();
            assert!(
                example.windows(lines.len()).any(|window| window == lines),
                "examples/apple-login/main.rs lacks this README code:\n{block}"
            );
        }
    }
}

/// Checks against Apple itself, which `.github/workflows/apple-live.yml` runs weekly.
#[cfg(test)]
mod live {
    use laravel::Application;

    use super::*;

    /// An application that reads the `APPLE_*` variables from the environment.
    fn app() -> Application {
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_providers(|providers| {
                providers.add(AppleServiceProvider);
            })
            .create()
    }

    #[tokio::test]
    #[ignore = "fetches Apple's keys"]
    async fn apples_keys_parse() {
        app()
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

    #[tokio::test]
    #[ignore = "calls Apple with the APPLE_* variables"]
    async fn apple_accepts_the_client_secret() {
        app()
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

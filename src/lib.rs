//! Sign in with Apple on Laravel Rust's social login.
//!
//! [`Apple`] is a [`Driver`](laravel::auth::social::Driver) registered as `apple` by
//! [`AppleServiceProvider`]. The framework still owns state, PKCE, and session login.
//! Apple's own pieces are stubs: the authorization start asks for a cross-site form POST,
//! [`callback`] accepts that POST, and [`ClientSecret::mint`] is the ES256 JWT minted for
//! one token request. [`Identity`] is the [`social::User`](laravel::auth::social::User) the
//! current session login already consumes.

use laravel::auth::social::{self, Driver, Profile, Tokens};
use laravel::config::{Config, Env, Section};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::http::Redirect;
use laravel::prelude::Valid;

/// Provider name for `social::redirect("apple")` and `APPLE_CLIENT_ID`.
pub const PROVIDER: &str = "apple";

/// Sign in with Apple. Register it with [`AppleServiceProvider`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Apple;

impl Driver for Apple {
    fn authorize_url(&self) -> String {
        todo!("Apple authorization URL")
    }

    fn token_url(&self) -> String {
        todo!("Apple token URL")
    }

    fn scopes(&self) -> &[&str] {
        todo!("Apple scopes")
    }

    async fn user(&self, _tokens: &Tokens<'_>) -> Result<Profile, social::Error> {
        todo!("Apple profile from the identity token")
    }
}

/// Team, key, and private key used to mint the client secret.
///
/// The Services ID stays `APPLE_CLIENT_ID`, which social login reads itself.
#[derive(Debug, Clone, Section)]
pub struct AppleConfig {
    #[env("APPLE_TEAM_ID", default = "")]
    pub team_id: String,
    #[env("APPLE_KEY_ID", default = "")]
    pub key_id: String,
    #[env("APPLE_PRIVATE_KEY", default = "")]
    pub private_key: String,
}

/// Registers [`Apple`] under [`PROVIDER`].
#[derive(Debug, Clone, Copy, Default)]
pub struct AppleServiceProvider;

impl ServiceProvider for AppleServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.social().extend(PROVIDER, |_config| Apple);
    }
}

/// Starts Sign in with Apple.
///
/// The authorization URL must use `response_mode=form_post`. Apple then posts the
/// callback as a cross-site form instead of a redirect the framework's GET callback can read.
pub async fn redirect() -> laravel::Result<Redirect> {
    // `response_mode` is not a parameter social login sets itself, so the driver may ask for it.
    let _pending = social::provider(PROVIDER).with([("response_mode", "form_post")]);
    todo!("redirect the session to Apple")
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
    #[serde(default)]
    pub id_token: Option<String>,
    /// JSON string Apple sends only on the first authorization.
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

/// Accepts Apple's form POST and returns the identity the session login consumes.
pub async fn callback(Valid(_form): Valid<Callback>) -> laravel::Result<Identity> {
    todo!("map Apple's form POST onto a social user")
}

/// ES256 JWT used as Apple's client secret. Mint a new one for each token request.
#[derive(Debug, Clone)]
pub struct ClientSecret {
    jwt: String,
}

impl ClientSecret {
    /// Signature algorithm Apple requires for this secret.
    pub const ALG: &'static str = "ES256";

    pub fn mint(_config: &AppleConfig) -> Self {
        todo!("mint a per-request ES256 JWT client secret")
    }

    pub fn as_str(&self) -> &str {
        &self.jwt
    }
}

/// The Apple user, as the social profile `Auth::login` is already built around.
pub type Identity = social::User;

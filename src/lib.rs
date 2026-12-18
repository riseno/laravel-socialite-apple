//! Sign in with Apple on Laravel Rust's social login.
//!
//! [`Apple`] is a [`Driver`](laravel::auth::social::Driver) registered as `apple` by
//! [`AppleServiceProvider`]. Apple's login doesn't fit `social::redirect` and `social::user`: it
//! posts the callback as a cross-site form, authenticates each token request with a freshly
//! signed ES256 JWT ([`ClientSecret`]), and binds the ID token to a `nonce`. So [`redirect`]
//! starts the login, and [`callback`] finishes it with the [`Identity`] the session login
//! consumes, which is [`social::User`].
//!
//! Use [`native_user`] for iOS credentials, or [`exchange_web_code`] when the server already
//! validated a web callback and deferred the exchange. [`revoke`] accepts a single access
//! or refresh token for the client that originally received it.

mod config;
mod driver;
mod http;
mod provider;
mod services;

use laravel::auth::social;

pub use config::{AppleConfig, AppleNativeConfig};
pub use driver::Apple;
pub use http::login::{Callback, Identity, callback, is_private_email, redirect};
pub use http::middleware::forget_login;
pub use provider::AppleServiceProvider;
pub use services::client_secret::ClientSecret;
pub use services::tokens::{AppleClient, RevocationToken, exchange_web_code, native_user, revoke};

/// Provider name, and the prefix of the `APPLE_*` variables.
pub const PROVIDER: &str = "apple";

/// The cookie that carries a login's state, nonce, and intended page through Apple's cross-site
/// POST.
pub const COOKIE: &str = "apple_login";

/// The session key that `Redirect::intended` reads. The framework doesn't export it.
const INTENDED: &str = "url.intended";

/// Apple's issuer, which is also the client secret's audience.
const ISSUER: &str = "https://appleid.apple.com";

// Anyone can post the callback. Keep only known Apple and OAuth error codes in diagnostics.
fn reported_error(message: &str, code: &str) -> social::Error {
    match code {
        "invalid_request"
        | "invalid_client"
        | "invalid_grant"
        | "unauthorized_client"
        | "unsupported_grant_type"
        | "invalid_scope"
        | "access_denied"
        | "unsupported_response_type"
        | "server_error"
        | "temporarily_unavailable" => provider_error(format!("{message} ({code})")),
        _ => provider_error(message),
    }
}

fn provider_error(message: impl Into<String>) -> social::Error {
    social::Error::Provider(message.into())
}

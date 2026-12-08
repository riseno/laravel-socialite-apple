//! Sign in with Apple on Laravel Rust's social login.
//!
//! [`Apple`] is a [`Driver`](laravel::auth::social::Driver) registered as `apple` by
//! [`AppleServiceProvider`]. Apple's login doesn't fit `social::redirect` and `social::user`: it
//! posts the callback as a cross-site form, authenticates each token request with a freshly
//! signed ES256 JWT ([`ClientSecret`]), and binds the ID token to a `nonce`. So [`redirect`]
//! starts the login, and [`callback`] finishes it with the [`Identity`] the session login
//! consumes, which is [`social::User`].

mod client_secret;
mod config;
mod driver;
mod login;
mod middleware;
mod provider;
mod tokens;

use laravel::auth::social;

pub use client_secret::ClientSecret;
pub use config::AppleConfig;
pub use driver::Apple;
pub use login::{Callback, Identity, callback, is_private_email, redirect};
pub use middleware::forget_login;
pub use provider::AppleServiceProvider;

/// Provider name, and the prefix of the `APPLE_*` variables.
pub const PROVIDER: &str = "apple";

/// The cookie that carries a login's state, nonce, and intended page through Apple's cross-site
/// POST.
pub const COOKIE: &str = "apple_login";

/// The session key that `Redirect::intended` reads. The framework doesn't export it.
const INTENDED: &str = "url.intended";

/// Apple's issuer, which is also the client secret's audience.
const ISSUER: &str = "https://appleid.apple.com";

fn provider_error(message: impl Into<String>) -> social::Error {
    social::Error::Provider(message.into())
}

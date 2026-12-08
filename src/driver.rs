use laravel::auth::social::{self, Driver, Profile, Tokens};

use crate::ISSUER;

/// Sign in with Apple. Register it with [`AppleServiceProvider`](crate::AppleServiceProvider).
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

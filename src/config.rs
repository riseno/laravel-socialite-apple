use std::fmt;

use laravel::config::Section;
use url::Url;

/// Native iOS settings, independent of the web Services ID.
#[derive(Clone, Debug, Section)]
pub struct AppleNativeConfig {
    /// The app's bundle ID without a team prefix. Required only for iOS.
    #[env("APPLE_BUNDLE_ID", default = "")]
    pub bundle_id: String,
}

/// The Services ID, its callback URL, and the key that signs the client secret.
///
/// The client ID and callback URL read the variables a built-in provider's client reads. Apple has
/// no `APPLE_CLIENT_SECRET`: [`ClientSecret::mint`] signs one with the team's key instead.
///
/// [`ClientSecret::mint`]: crate::ClientSecret::mint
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
    pub(crate) fn callback_url(&self) -> String {
        laravel::url::to(
            self.redirect_uri
                .as_deref()
                .unwrap_or("/auth/apple/callback"),
        )
    }

    pub(crate) fn callback_path(&self) -> Option<String> {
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

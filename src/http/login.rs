use laravel::auth::social::{self, Driver, Email, Provider, Token};
use laravel::cookie::{Cookie, SameSite};
use laravel::http::Redirect;
use laravel::session::Session;
use laravel::time::{SignedDuration, ToSpan};
use laravel::validation::ValidRequest;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subtle::ConstantTimeEq;
use url::{Position, Url};

use crate::services::tokens::{exchange, verify};
use crate::{Apple, AppleConfig, COOKIE, ClientSecret, INTENDED, PROVIDER, provider_error};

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
/// [`forget_login`]: crate::forget_login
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

/// The Apple user, as the social profile `Auth::login` is already built around.
pub type Identity = social::User;

/// Apple sends `email_verified` and `is_private_email` as either `true` or `"true"`.
fn flag(claim: &Value) -> bool {
    *claim == true || *claim == "true"
}

#[cfg(test)]
mod tests {
    use serde_json::json;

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
}

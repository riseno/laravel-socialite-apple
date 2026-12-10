use laravel::config::Section;
use laravel::http::{Method, Next, Request, Response};

use crate::{AppleConfig, COOKIE};

/// Expires [`COOKIE`] on the response to Apple's callback, whether the login worked or not, so a
/// login's state and nonce are used once. [`AppleServiceProvider`] adds it to the `web` group.
///
/// [`AppleServiceProvider`]: crate::AppleServiceProvider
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

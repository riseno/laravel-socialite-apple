# laravel-socialite-apple

Sign in with Apple for [Laravel Rust social login](https://laravel.com/rust/docs/social-login).

## Why

Apple's login doesn't fit `social::redirect` and `social::user`: it posts the callback as a cross-site form, needs a client secret signed for each token request, and binds the ID token to a nonce. [`laravel-socialite-providers` 0.3.0](https://crates.io/crates/laravel-socialite-providers/0.3.0) covers the other providers and omits Apple. This crate adds the [`Driver`](https://docs.rs/laravel-rust/0.3.0/laravel/auth/social/trait.Driver.html) and the two routes Apple needs, and hands back the same `social::User` as the other providers.

## Requirements

Rust 1.99 or newer and `laravel-rust` 0.3.0. For `laravel-rust` 0.2, use `laravel-socialite-apple = "0.1"`.

## Install

The published [0.2.1 release](https://docs.rs/laravel-socialite-apple/0.2.1/laravel_socialite_apple/) supports the browser flow shown below.

```toml
laravel-socialite-apple = "0.2"
```

Version 0.2.1 predates [native iOS sign-in, deferred web exchange and revocation](#server-operations). If you use these APIs from Git, pin the full commit hash in your application.

## At a glance

```rust
// src/app.rs: register the `apple` driver, configured by the APPLE_* variables in .env.
providers.add(laravel_socialite_apple::AppleServiceProvider);

// routes/web.rs: send the user to Apple, and take Apple's cross-site POST back.
route.get("/auth/apple/redirect", laravel_socialite_apple::redirect);
route
    .post("/auth/apple/callback", social::apple_callback)
    .without_middleware::<PreventRequestForgery>();

// In social::apple_callback: check Apple's answer, then log in as with any other provider.
let profile = laravel_socialite_apple::callback(input).await?; // a social::User
let private_email = laravel_socialite_apple::is_private_email(&profile);
auth.login(&user).remember(true).await?;
```

The [API reference](docs/api.md) lists the available functions, settings and errors.

## Contents

- [Setting up](#setting-up)
- [Server operations](#server-operations)
- [Adding the routes](#adding-the-routes)
- [Logging the user in](#logging-the-user-in)
- [The login cookie](#the-login-cookie)
- [Following a login in the log](#following-a-login-in-the-log)
- [Testing your app](#testing-your-app)
- [Limits](#limits)
- [Testing the crate](#testing-the-crate)
- [License](#license)

## Setting up

Register the provider once in the server application's `src/app.rs`.

```rust
.with_providers(|providers| {
    providers.add(laravel_socialite_apple::AppleServiceProvider);
})
```

Set these values in the server's ignored `.env` file or deployment secrets. Keep the signing key outside the checkout and all client builds.

```ini
APPLE_CLIENT_ID=com.example.web     # the Services ID
APPLE_BUNDLE_ID=com.example.app     # iOS only, without the team prefix
APPLE_TEAM_ID=ABCDE12345
APPLE_KEY_ID=FGHIJ67890
APPLE_PRIVATE_KEY=/path/to/AuthKey_FGHIJ67890.p8   # or the PEM contents
APPLE_REDIRECT_URI=/auth/apple/callback            # default for the browser routes
```

- For web sign-in, create a Services ID and a Sign in with Apple key in your Apple developer account. Register the HTTPS callback URL for the Services ID. Apple does not accept `localhost`. For [deferred exchange](docs/api.md#deferred-web-exchange), register a canonical URL such as `https://login.example.com/auth/apple/callback` and set `APPLE_REDIRECT_URI` to exactly that value. Use a lowercase host and omit the default `:443` port.
- For iOS, set `APPLE_BUNDLE_ID` on the server along with the team ID, key ID and private key. An iOS-only app can omit both web settings. A web-only app can leave the bundle ID empty.
- There is no `APPLE_CLIENT_SECRET`. Each token request gets a fresh ES256 JWT, signed with the key and valid for five minutes.
- The browser routes need the Services ID and a working signing key. Missing credentials produce a `404` and a warning.

## Server operations

- [`native_user(identity_token, authorization_code, expected_nonce)`](docs/api.md#native-ios) verifies the ID token from AuthenticationServices before exchanging the authorization code. It checks both signed tokens against the configured bundle ID and the original nonce.
- [`exchange_web_code`](docs/api.md#deferred-web-exchange) returns a verified profile after your server validates the return, confirms the original Services ID and callback URL, and consumes the attempt. The browser `callback` already exchanges the code.
- [`revoke`](docs/api.md#revocation) submits one refresh or access token for the client that received it. Before choosing `AppleClient::Ios` or `AppleClient::Web`, check the grant's recorded client ID against the current bundle ID or Services ID, respectively. Skip revocation if they differ. Only HTTP 200 confirms revocation.

For both sign-in calls, use the exact nonce your server bound to the attempt at launch. Never take the expected nonce from the incoming credentials. Codes are single-use. If verification or exchange fails, the call returns no identity or tokens. Start a new sign-in with a fresh code.

## Adding the routes

Apple's login uses this crate's `redirect` and your own callback handler, next to your other providers' routes.

```rust
use laravel::auth::RedirectIfAuthenticated;
use laravel::http::middleware::PreventRequestForgery;
use laravel::prelude::*;

use crate::http::handlers::social;

pub fn routes(route: &mut Router) {
    route.middleware(RedirectIfAuthenticated).group(|route| {
        route.get("/auth/apple/redirect", laravel_socialite_apple::redirect);
        route
            .post("/auth/apple/callback", social::apple_callback)
            .without_middleware::<PreventRequestForgery>();
    });
}
```

- `redirect` sends the user to Apple, asking for their name and email address.
- Keep both routes in the `web` group. It gives them a session, and its `EncryptCookies` reads the [login cookie](#the-login-cookie).
- The callback skips `PreventRequestForgery` because Apple can't send a CSRF token. The login cookie's `state` check takes its place.

## Logging the user in

Your callback handler turns Apple's answer into a logged-in user, as for any other provider.

```rust
use laravel::auth::Auth;
use laravel::auth::social;
use laravel::prelude::*;
use laravel::validation::ValidRequest;
use laravel_socialite_apple::Callback;

use crate::http::handlers::{dashboard, login};
use crate::models::User;

pub async fn apple_callback(
    auth: Auth<User>,
    input: ValidRequest<Callback>,
) -> laravel::Result<Redirect> {
    let profile = match laravel_socialite_apple::callback(input).await {
        Ok(profile) => profile,
        Err(social::Error::Denied) => return Ok(redirect!(login::show)),
        Err(error) => return Err(error.into()),
    };

    let Some(user) = find_or_create_user(&profile).await? else {
        return Ok(redirect!(login::show)
            .with("status", "We couldn't confirm your email address."));
    };
    auth.login(&user).remember(true).await?;

    Ok(Redirect::intended(dashboard::show, ()))
}
```

- `callback` returns the same `social::User` that `social::user` does, so the rest of the [social login guide](https://laravel.com/rust/docs/social-login#logging-the-user-in) applies unchanged. Look up returning users by their Apple subject (`profile.id`). The in-memory example requires a verified email on every login, but a returning user may have no email claim.
- Apple sends the user's name on their first authorization only, so store `profile.name` when you create the account.
- `laravel_socialite_apple::is_private_email(&profile)` tells you whether the address is an Apple private relay address.
- A callback reporting `user_cancelled_authorize` returns `social::Error::Denied`. Anyone can post an error before the state check. Treat [callback errors](docs/api.md#errors) as untrusted diagnostics.

## The login cookie

The browser leaves the `SameSite=Lax` session cookie off Apple's cross-site POST, so `redirect` keeps the login in an `apple_login` cookie instead.

- The cookie holds the login's state and nonce, and the page `Redirect::intended` would have returned to. It's encrypted by the `web` group, `HttpOnly`, `SameSite=None; Secure` so the POST carries it, and expires after 15 minutes.
- `callback` checks the posted `state`, and the ID token's `nonce`, against it.
- The callback runs in a new session. `callback` puts the intended page into it, when the page is on your site, so `Redirect::intended` works after `auth.login`. Nothing else from the old session is there.
- You don't need to clear the cookie. `AppleServiceProvider` adds the `forget_login` middleware to the `web` group, which expires it on the response to Apple's callback, whether the login worked or not. To manage the cookie yourself, remove it in `src/app.rs` with `web.remove::<laravel_socialite_apple::forget_login>()`.

## Following a login in the log

Turn on the crate's debug lines to see where a login stops.

```ini
LOG_LEVEL=info,laravel_socialite_apple=debug
```

The debug lines show the redirect, whether the callback carried the login cookie, a successful state check and cookie expiry. Keep credentials and full profiles out of application logs.

## Testing your app

`social::fake()` doesn't cover Apple's routes, so fake Apple's endpoints with `client::fake()` instead.

[tests/apple.rs](tests/apple.rs) fakes Apple's `/auth/token`, `/auth/keys` and `/auth/revoke` endpoints. It signs ID tokens with test-only RSA keys and posts the encrypted login cookie the way a browser does.

## Limits

- Apple's keys are fetched for each signature check, twice for a successful native sign-in.
- `redirect` doesn't answer an Inertia visit with a `409`, as `social::redirect` does. Link to it with a plain `<a>`, not an Inertia `<Link>`.

## Testing the crate

The example app and the optional live checks cover the browser flow and signing setup.

- `examples/apple-login` is a small app with this README's setup, routes and callback handler in it, word for word, and CI builds it. [docs/manual-test.md](docs/manual-test.md) walks through signing in to it with a real Apple ID.
- `.github/workflows/apple-live.yml` schedules a weekly check of Apple's keys and the newest `laravel-rust`. It checks the client secret only when the required secrets are set. It does not exercise a live iOS login or revoke a token.

## License

MIT. See [LICENSE](LICENSE).

# laravel-socialite-apple

Sign in with Apple for [Laravel Rust social login](https://laravel.com/rust/docs/social-login).

## Why

Apple's login doesn't fit `social::redirect` and `social::user`: it posts the callback as a cross-site form, needs a client secret signed for each token request, and binds the ID token to a nonce. [`laravel-socialite-providers` 0.3.0](https://crates.io/crates/laravel-socialite-providers/0.3.0) covers the other providers and omits Apple. This crate adds the [`Driver`](https://docs.rs/laravel-rust/0.3.0/laravel/auth/social/trait.Driver.html) and the two routes Apple needs, and hands back the same `social::User` as the other providers.

## Requirements

Rust 1.99 or newer and `laravel-rust` 0.3.0. For `laravel-rust` 0.2, use `laravel-socialite-apple = "0.1"`.

## Install

```toml
laravel-socialite-apple = "0.2"
```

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

Every setting, error and public item is in [docs/api.md](docs/api.md), and on [docs.rs](https://docs.rs/laravel-socialite-apple).

## Contents

- [Setting up](#setting-up)
- [Adding the routes](#adding-the-routes)
- [Logging the user in](#logging-the-user-in)
- [The login cookie](#the-login-cookie)
- [Following a login in the log](#following-a-login-in-the-log)
- [Testing your app](#testing-your-app)
- [Limits](#limits)
- [Testing the crate](#testing-the-crate)
- [License](#license)

## Setting up

Register the provider in `src/app.rs`, and give it your Services ID and Sign in with Apple key.

```rust
.with_providers(|providers| {
    providers.add(laravel_socialite_apple::AppleServiceProvider);
})
```

```ini
APPLE_CLIENT_ID=com.example.web     # the Services ID
APPLE_TEAM_ID=ABCDE12345
APPLE_KEY_ID=FGHIJ67890
APPLE_PRIVATE_KEY=/path/to/AuthKey_FGHIJ67890.p8   # or the PEM contents
APPLE_REDIRECT_URI=/auth/apple/callback            # optional, this is the default
```

- In your Apple developer account, create a Services ID and a Sign in with Apple key, and register the callback URL for the Services ID. Apple takes HTTPS URLs only, and not `localhost`.
- There is no `APPLE_CLIENT_SECRET`. Each token request gets a fresh ES256 JWT, signed with the key and valid for five minutes.
- Until every variable is set and the key can sign, the Apple routes answer `404`, and the log says what to fix.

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

- `callback` returns the same `social::User` that `social::user` does, so the rest of the [social login guide](https://laravel.com/rust/docs/social-login#logging-the-user-in) applies unchanged. `find_or_create_user` is the guide's.
- Apple sends the user's name on their first authorization only, so store `profile.name` when you create the account.
- `laravel_socialite_apple::is_private_email(&profile)` tells you whether the address is an Apple private relay address.
- A user who cancels at Apple gets `social::Error::Denied`. The other errors are in [docs/api.md](docs/api.md#errors).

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

The log then shows the redirect and its `redirect_uri`, the callback and whether its login cookie came along, the state check, the token exchange, the ID token check, and the expired cookie.

## Testing your app

`social::fake()` doesn't cover Apple's routes, so fake Apple's endpoints with `client::fake()` instead.

[tests/apple.rs](tests/apple.rs) fakes `appleid.apple.com/auth/token` and `appleid.apple.com/auth/keys`, with an ID token signed by a test-only RSA key, and posts the callback the way a browser does.

## Limits

- Apple's keys are fetched on every login, with no cache.
- `redirect` doesn't answer an Inertia visit with a `409`, as `social::redirect` does. Link to it with a plain `<a>`, not an Inertia `<Link>`.

## Testing the crate

The example app and a weekly run against Apple check what the faked tests can't.

- `examples/apple-login` is a small app with this README's setup, routes and callback handler in it, word for word, and CI builds it. [docs/manual-test.md](docs/manual-test.md) walks through signing in to it with a real Apple ID.
- Each week, `.github/workflows/apple-live.yml` checks that Apple's keys parse, that Apple accepts the client secret, and that the crate passes its tests on the newest `laravel-rust`.

## License

MIT. See [LICENSE](LICENSE).

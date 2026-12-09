# laravel-socialite-apple

Sign in with Apple for [Laravel Rust social login](https://laravel.com/rust/docs/social-login). This crate is a [`Driver`](https://docs.rs/laravel-rust/0.3.0/laravel/auth/social/trait.Driver.html) on the framework's existing extension point. [`laravel-socialite-providers` 0.3.0](https://crates.io/crates/laravel-socialite-providers/0.3.0) covers the other providers and omits Apple.

Requires Rust 1.99 or newer and `laravel-rust` 0.3.0. Add the crate to `Cargo.toml`:

```toml
laravel-socialite-apple = "0.2"
```

0.1.x is for `laravel-rust` 0.2. Then register the provider in `src/app.rs`:

```rust
.with_providers(|providers| {
    providers.add(laravel_socialite_apple::AppleServiceProvider);
})
```

## Configuration

Create a Services ID and a Sign in with Apple key in your Apple developer account, and register your callback URL (HTTPS, not `localhost`) for the Services ID:

```ini
APPLE_CLIENT_ID=com.example.web     # the Services ID
APPLE_TEAM_ID=ABCDE12345
APPLE_KEY_ID=FGHIJ67890
APPLE_PRIVATE_KEY=/path/to/AuthKey_FGHIJ67890.p8   # or the PEM contents
APPLE_REDIRECT_URI=/auth/apple/callback            # optional, this is the default
```

There is no `APPLE_CLIENT_SECRET`. Each token request gets a fresh ES256 JWT, signed with the key and valid for five minutes. Until every variable is set and the key can sign, the Apple routes respond `404` and log which variable to fix.

## Routes

Apple doesn't fit `social::redirect` and `social::user`. Its callback is a form POST from `appleid.apple.com`, its token requests need a client secret signed for each request, and its ID token carries a nonce. Use this crate's `redirect` and `callback` for Apple, next to your other providers:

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

`callback` returns the same `social::User` that `social::user` does, so the rest of the [social login guide](https://laravel.com/rust/docs/social-login#logging-the-user-in) applies unchanged:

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

`find_or_create_user` is the one from the guide. Apple sends the user's name only on their first authorization, so store `profile.name` when you create the account. `laravel_socialite_apple::is_private_email(&profile)` tells you whether the address is an Apple private relay address.

## The cross-site callback

The browser leaves the `SameSite=Lax` session cookie off Apple's cross-site POST, so the session can't hold the login's state. `redirect` puts the state and nonce in an `apple_login` cookie instead: encrypted by the `web` group, `HttpOnly`, `SameSite=None; Secure` so the POST carries it, and expiring after 15 minutes. `callback` checks the posted `state` against it and the ID token's `nonce` against it.

That state check takes the place of the CSRF token Apple can't send, which is why the callback route skips `PreventRequestForgery`. Keep both routes in the `web` group so `EncryptCookies` can read the cookie and they have a session.

The callback runs in a new session, since the old session cookie didn't come along. So the cookie also carries the page `Redirect::intended` would have returned to, and `callback` puts it into the new session, as long as it's a page on your site. `Redirect::intended` then works after `auth.login` as it does for any other login. Anything else the application stored in the old session isn't there.

You don't need to clear the cookie. `AppleServiceProvider` adds the `forget_login` middleware to the `web` group, and it expires `apple_login` on the response to Apple's callback, whether the login worked or failed. To manage the cookie yourself, remove the middleware in `src/app.rs` with `web.remove::<laravel_socialite_apple::forget_login>()`.

## Logging

With `laravel_socialite_apple=debug` in `LOG_LEVEL`, the log follows each login: the redirect and its `redirect_uri`, the callback and whether its login cookie came along, the state check, the token exchange, the ID token check, and the expired cookie.

## Testing

`social::fake()` doesn't cover Apple's routes. Fake Apple's token and key endpoints with `client::fake()` instead, as `tests/apple.rs` does.

`examples/apple-login` is a small app with this README's code in it, and CI builds it. [docs/manual-test.md](docs/manual-test.md) walks through signing in to it with a real Apple ID. Each week, `.github/workflows/apple-live.yml` checks that Apple's keys parse, that Apple accepts the client secret, and that the crate builds and passes its tests on the newest `laravel-rust`.

## License

MIT. See [LICENSE](LICENSE).

# laravel-socialite-apple

Sign in with Apple for [Laravel Rust social login](https://laravel.com/rust/docs/social-login). This crate is a [`Driver`](https://docs.rs/laravel-rust/0.2.0/laravel/auth/social/trait.Driver.html) on the framework's existing extension point. [`laravel-socialite-providers` 0.2.0](https://crates.io/crates/laravel-socialite-providers/0.2.0) covers the other providers and omits Apple.

Scaffold only. The Apple protocol is not implemented. The public stubs are the authorization start, the cross-site form POST callback, a per-request ES256 JWT client secret, and the social identity the session login already consumes.

Requires Rust 1.99 or newer and `laravel-rust` 0.2.0.

```rust
use laravel::Application;

Application::configure().with_providers(|providers| {
    providers.add(laravel_socialite_apple::AppleServiceProvider);
});
```

Register `POST /auth/apple/callback` with `laravel_socialite_apple::callback`. Apple posts that callback as a form from another site, so the framework's GET callback does not receive it. `Identity` is `laravel::auth::social::User`.

Set `APPLE_CLIENT_ID` for the Services ID. `APPLE_TEAM_ID`, `APPLE_KEY_ID`, and `APPLE_PRIVATE_KEY` are the key [`ClientSecret::mint`] uses. Publication to crates.io is disabled.

## License

MIT. See [LICENSE](LICENSE).

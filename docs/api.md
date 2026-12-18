# laravel-socialite-apple reference

Import these items from the crate root, `laravel_socialite_apple`. The [README](../README.md) shows the browser flow. `native_user`, `exchange_web_code`, `revoke`, `AppleNativeConfig`, `AppleClient` and `RevocationToken` were added after [0.2.1](https://docs.rs/laravel-socialite-apple/0.2.1/laravel_socialite_apple/).

- [Items](#items)
- [Configuration](#configuration)
- [Native iOS](#native-ios)
- [Deferred web exchange](#deferred-web-exchange)
- [Revocation](#revocation)
- [The identity](#the-identity)
- [Errors](#errors)
- [What Apple is sent](#what-apple-is-sent)
- [The ID token checks](#the-id-token-checks)
- [The login cookie](#the-login-cookie)

## Items

| Item | What it does |
| --- | --- |
| `AppleServiceProvider` | Discovers `AppleConfig` and `AppleNativeConfig`, registers `Apple` under `PROVIDER`, and appends `forget_login` to the `web` group |
| `Apple` | The social `Driver`: Apple's authorize and token URLs, and the scopes `name email`. Its `user` always fails with `social::Error::Provider`, since the login finishes in `callback` |
| `redirect(session: Session) -> laravel::Result<Redirect>` | Route handler that mints a client secret to check the key, sets the [login cookie](#the-login-cookie), and redirects to Apple |
| `callback(input: ValidRequest<Callback>) -> Result<Identity, social::Error>` | Checks the posted `state`, exchanges the code, verifies the ID token, and returns the user. Puts the intended page into the new session |
| `native_user(identity_token, authorization_code, expected_nonce)` | Checks both iOS ID tokens and returns `Result<Identity, social::Error>` |
| `exchange_web_code(code, expected_nonce)` | Exchanges a validated web return's code and returns `Result<Identity, social::Error>` |
| `revoke(issuing_client, token)` | Revokes one token and returns `Result<(), social::Error>` |
| `AppleClient` | `Web` for the configured Services ID or `Ios` for the configured bundle ID |
| `RevocationToken` | `Refresh(value)` or `Access(value)`. `Debug` redacts the value |
| `Callback` | Apple's posted form: `state`, `code`, `id_token` (not used: the exchanged ID token is verified instead), `user` (JSON, first authorization only), `error`. Anyone may post it |
| `Identity` | Laravel's `social::User` profile. The application resolves a local account before calling `Auth::login`. See [The identity](#the-identity) |
| `is_private_email(identity: &Identity) -> bool` | Whether the address is an Apple private relay address, from the `is_private_email` claim |
| `forget_login` | Middleware that expires `COOKIE` on a `POST` to the callback path that carries it, whether the login worked or not |
| `ClientSecret` | The ES256 JWT Apple takes as a client secret. `ClientSecret::mint(&AppleConfig)` signs one, `as_str()` returns it, and `Debug` redacts it |
| `ClientSecret::ALG` | `"ES256"` |
| `ClientSecret::LIFETIME` | `300` seconds. Apple accepts up to six months, but each secret signs one request made straight away |
| `AppleConfig` | The web settings and shared signing credentials. `Debug` redacts `private_key` |
| `AppleNativeConfig` | The iOS bundle ID. See [Configuration](#configuration) |
| `PROVIDER` | `"apple"`: the driver's name, and the prefix of the variables |
| `COOKIE` | `"apple_login"`: the login cookie's name |

## Configuration

Register `AppleServiceProvider` once. It loads `AppleConfig` and `AppleNativeConfig` from your server application's environment. See the [example settings](../README.md#setting-up). Keep the signing key outside the repository and client builds. Each exchange or revocation signs a fresh client secret. There is no `APPLE_CLIENT_SECRET`.

| Variable | Field | Default | Meaning |
| --- | --- | --- | --- |
| `APPLE_CLIENT_ID` | `client_id` | empty | The Services ID, such as `com.example.web` |
| `APPLE_BUNDLE_ID` | `bundle_id` on `AppleNativeConfig` | empty | The iOS bundle ID, such as `com.example.app`, without the team prefix |
| `APPLE_TEAM_ID` | `team_id` | empty | The Team ID, the client secret's `iss` |
| `APPLE_KEY_ID` | `key_id` | empty | The Sign in with Apple key's ID, the client secret's `kid` |
| `APPLE_PRIVATE_KEY` | `private_key` | empty | The `.p8` key's PEM contents, or the path of the `.p8` file |
| `APPLE_REDIRECT_URI` | `redirect_uri` | `/auth/apple/callback` | The browser routes can resolve a relative path. Deferred exchange requires the exact absolute HTTPS URL registered for the Services ID |

All flows need the team ID, key ID and private key. Web sign-in and web revocation also need the Services ID. Web calls ignore the bundle ID. Native sign-in and revocation require the bundle ID and work with both web variables unset.

## Native iOS

The iOS app uses AuthenticationServices to present Sign in with Apple and sends the identity token and authorization code to your server. `native_user` reads the bundle ID from `AppleNativeConfig`. Never select the client from submitted fields or token claims.

Have the server generate a nonce for the attempt. Pass the exact value the app sent to Apple, retrieved from that server-side attempt. Never derive the expected value from the incoming token. All three arguments are borrowed strings (`&str`).

```rust
use laravel_socialite_apple::native_user;

let profile = native_user(identity_token, authorization_code, expected_nonce).await?;
```

The server verifies the supplied ID token before sending the code, then verifies the exchanged ID token. Both must match the bundle ID and nonce, and their subjects must match exactly. The original must still be valid when the exchange and key checks finish. No browser cookie, session or callback URL is required.

## Deferred web exchange

Use this call when your application handles the web return and waits for confirmation. The ordinary `callback` exchanges the code immediately, so choose one path per attempt.

1. At launch, generate the state and nonce on the server. Bind both values, the Services ID and exact registered callback URL to the attempt on the server. Set `APPLE_REDIRECT_URI` explicitly, for example to `https://login.example.com/auth/apple/callback`. Use a canonical absolute HTTPS URL without credentials or a fragment. The URL must round-trip through `url::Url` unchanged. For example, an explicit `:443` port would be stripped, so the exchange rejects that configuration before contacting Apple.
2. Validate the return against that attempt, including the posted state. Handle cancellation and errors yourself. Verify that the configured Services ID and callback URL still match those used at launch.
3. After confirmation, consume the attempt once and pass its original nonce and the returned code as `&str`. The function uses the configured callback URL even if confirmation runs on a different host. It cannot check state or recover a nonce from cookies or the session.

```rust
use laravel_socialite_apple::exchange_web_code;

let profile = exchange_web_code(code, expected_nonce).await?;
```

Web and native codes are single-use. A failed exchange or verification returns no identity or grant, even if Apple has already consumed the code. Start a fresh sign-in after failure. Your application decides whether to sign the user in. The package never revokes a token automatically.

## Revocation

Your application controls token storage, retention and when to revoke. If you keep a grant, protect its credentials and record the issuing client ID alongside it. Keep credentials and full profiles out of logs and client responses.

The token alone cannot tell the crate which client received it. Before choosing `AppleClient::Ios`, check that the recorded ID matches the current `APPLE_BUNDLE_ID`. Before choosing `AppleClient::Web`, check it against the current `APPLE_CLIENT_ID`. Skip revocation if the IDs differ.

For a matching iOS grant, pass the refresh token as `&str`.

```rust
use laravel_socialite_apple::{AppleClient, RevocationToken, revoke};

revoke(AppleClient::Ios, RevocationToken::Refresh(token)).await?;
```

Use `RevocationToken::Access(token)` for an access token from either client. The call sends one token and never retries, changes clients, substitutes another token or modifies local accounts or sessions.

Only HTTP 200 returns `Ok(())`, including an empty response for an already invalidated token. A timeout, connection failure or any other status, including 204 or a refusal with `invalid_grant`, leaves revocation unconfirmed.

## The identity

`callback`, `native_user` and `exchange_web_code` return the same `social::User` shape. The exchanged ID token supplies the profile. On iOS, if only the original verified token includes an email address, its claims supply the entire profile instead. The address, verification and relay flags, and `raw` always come from the same signed payload.

| Field | Value |
| --- | --- |
| `provider` | `apple` |
| `id` | The ID token's `sub`, the same on every login |
| `name` | Only `callback` can set this from the posted `user` on first authorization. Otherwise `None` |
| `email` | Optional. `verified` comes from `email_verified` (`true` or `"true"`). A returning user may have no address |
| `nickname`, `avatar` | `None` |
| `token` | Always from the exchange. `access` is required, `refresh` is `None` for a missing or blank refresh token, `expires_at` comes from `expires_in`, and scopes are empty |
| `raw` | The ID token's claims, including `is_private_email` |

## Errors

Laravel maps each `social::Error` to the following HTTP status when propagated from a handler with `?`. Provider errors omit response bodies and credential values.

| Error | Status | When |
| --- | --- | --- |
| `NotConfigured` | 404 | Required credentials are missing, the iOS bundle ID is missing or blank on a native call, the key cannot sign, or the deferred callback URL is missing or invalid |
| `Denied` | 403 | The callback reported `error=user_cancelled_authorize` |
| `InvalidState` | 403 | Missing login cookie, incorrect state, missing code, blank input, missing or mismatched nonce, conflicting native subjects, or the original token expired during exchange |
| `Provider` | 502 | Other Apple errors, failed provider requests, invalid responses or signing keys, other ID token verification failures, or unconfirmed revocation after sending |

Only recognized Apple or OAuth error codes appear in `Provider` messages, for example `Apple refused the token exchange (invalid_grant)`. A refused exchange or unconfirmed revocation includes a code only if the response is a JSON object with a single top-level `error` string. Unknown codes and malformed responses leave the message generic. The crate never includes `error_description`.

Anyone can post a callback. `callback` reads the form's `error` before checking `state`, so even a recognized code such as `server_error` is an untrusted report. Use it only for diagnostics.

## What Apple is sent

| Request | Parameters |
| --- | --- |
| Redirect to `https://appleid.apple.com/auth/authorize` | `client_id`, `redirect_uri`, `response_type=code`, `scope=name email`, `response_mode=form_post`, `state`, `nonce` (40 random characters each) |
| `POST https://appleid.apple.com/auth/token` | `client_id`, `client_secret`, `code`, `grant_type=authorization_code`. Web requests also include the original `redirect_uri`. iOS omits it |
| `POST https://appleid.apple.com/auth/revoke` | `client_id`, `client_secret`, `token`, `token_type_hint` (`refresh_token` or `access_token`) |
| `GET https://appleid.apple.com/auth/keys` | None. Fetched for each signature check, twice on a successful iOS login |

Both POSTs use URL-encoded forms. The server uses a dedicated Laravel HTTP client for exchange, revocation and key retrieval. Each request has a ten-second timeout. The client follows no redirects and makes no retries.

The client secret's header is `alg=ES256` and `kid=APPLE_KEY_ID`. Its claims are `iss=APPLE_TEAM_ID`, `iat`, `exp=iat+300`, `aud=https://appleid.apple.com` and `sub` equal to the request's `client_id` (Services ID for web, bundle ID for iOS).

## The ID token checks

Each token must use `RS256` and have a nonblank `kid` matching exactly one key in Apple's current set. That key must be an RSA signing key eligible for `RS256`. The signature must verify. The issuer must be `https://appleid.apple.com`, the audience must equal the selected client ID, `exp` must be in the future and `sub` must be nonblank. The nonce must match byte for byte. The browser callback reads the expected nonce from the login cookie. The standalone calls use the supplied `expected_nonce`.

## The login cookie

| | |
| --- | --- |
| Name | `apple_login` (`COOKIE`) |
| Holds | The login's `state` and `nonce`, and the session's intended page (`url.intended`) |
| Attributes | Encrypted by the `web` group, `HttpOnly`, `SameSite=None`, `Secure`, `Max-Age=900` |
| Expired by | `forget_login`, on the response to Apple's callback |

`callback` puts the intended page into the new session only when it's on the application's site, as the URL parser reads it (`//host`, backslashes and tabs included).

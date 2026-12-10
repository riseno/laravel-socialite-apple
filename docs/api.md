# laravel-socialite-apple reference

Every public item is at the crate root, as `laravel_socialite_apple::Name`. The [README](../README.md) shows how to use them, and [docs.rs](https://docs.rs/laravel-socialite-apple) has the full documentation.

- [Items](#items)
- [Configuration](#configuration)
- [The identity](#the-identity)
- [Errors](#errors)
- [What Apple is sent](#what-apple-is-sent)
- [The ID token checks](#the-id-token-checks)
- [The login cookie](#the-login-cookie)

## Items

| Item | What it does |
| --- | --- |
| `AppleServiceProvider` | Discovers `AppleConfig`, registers `Apple` under `PROVIDER`, and appends `forget_login` to the `web` group |
| `Apple` | The social `Driver`: Apple's authorize and token URLs, and the scopes `name email`. Its `user` always fails with `social::Error::Provider`, since the login finishes in `callback` |
| `redirect(session: Session) -> laravel::Result<Redirect>` | Route handler that mints a client secret to check the key, sets the [login cookie](#the-login-cookie), and redirects to Apple |
| `callback(input: ValidRequest<Callback>) -> Result<Identity, social::Error>` | Checks the posted `state`, exchanges the code, verifies the ID token, and returns the user. Puts the intended page into the new session |
| `Callback` | Apple's posted form: `state`, `code`, `id_token` (not used: the exchanged ID token is verified instead), `user` (JSON, first authorization only), `error`. Anyone may post it |
| `Identity` | `social::User`, the type `Auth::login` already takes. See [The identity](#the-identity) |
| `is_private_email(identity: &Identity) -> bool` | Whether the address is an Apple private relay address, from the `is_private_email` claim |
| `forget_login` | Middleware that expires `COOKIE` on a `POST` to the callback path that carries it, whether the login worked or not |
| `ClientSecret` | The ES256 JWT Apple takes as a client secret. `ClientSecret::mint(&AppleConfig)` signs one, `as_str()` returns it, and `Debug` redacts it |
| `ClientSecret::ALG` | `"ES256"` |
| `ClientSecret::LIFETIME` | `300` seconds. Apple accepts up to six months, but each secret signs one request made straight away |
| `AppleConfig` | The configuration section, under [Configuration](#configuration). `Debug` redacts `private_key` |
| `PROVIDER` | `"apple"`: the driver's name, and the prefix of the variables |
| `COOKIE` | `"apple_login"`: the login cookie's name |

## Configuration

`AppleConfig` reads these. There is no `APPLE_CLIENT_SECRET`.

| Variable | Field | Default | Meaning |
| --- | --- | --- | --- |
| `APPLE_CLIENT_ID` | `client_id` | empty | The Services ID, such as `com.example.web` |
| `APPLE_TEAM_ID` | `team_id` | empty | The Team ID, the client secret's `iss` |
| `APPLE_KEY_ID` | `key_id` | empty | The Sign in with Apple key's ID, the client secret's `kid` |
| `APPLE_PRIVATE_KEY` | `private_key` | empty | The `.p8` key's PEM contents, or the path of the `.p8` file |
| `APPLE_REDIRECT_URI` | `redirect_uri` | `/auth/apple/callback` | The callback URL registered for the Services ID. A path is relative to the application's URL |

While a variable is empty, or the key can't be read or sign, `redirect` and `callback` fail with `NotConfigured`, and a warning says what to fix.

## The identity

What `callback` fills in on `social::User`:

| Field | Value |
| --- | --- |
| `provider` | `apple` |
| `id` | The ID token's `sub`, the same on every login |
| `name` | First and last name from the posted `user`, on the first authorization only; otherwise `None` |
| `email` | The `email` claim, `verified` from `email_verified` (`true` or `"true"`) |
| `nickname`, `avatar` | `None` |
| `token` | `access_token`, `refresh_token`, `expires_at` from `expires_in`, and no scopes |
| `raw` | The ID token's claims, including `is_private_email` |

## Errors

`callback` fails with these `social::Error` variants, and `redirect` with `NotConfigured`. Returned with `?`, each answers with its own status.

| Error | Status | When |
| --- | --- | --- |
| `NotConfigured` | 404 | A variable is empty, or the key can't be read or sign |
| `Denied` | 403 | The user cancelled at Apple (`error=user_cancelled_authorize`) |
| `InvalidState` | 403 | The login cookie is missing, the posted `state` doesn't match it, Apple posted no code, or the ID token's `nonce` belongs to another login |
| `Provider` | 502 | Apple posted another error, the token endpoint couldn't be reached or refused the code, its response or keys can't be read, or the ID token fails a check |

## What Apple is sent

| Request | Parameters |
| --- | --- |
| Redirect to `https://appleid.apple.com/auth/authorize` | `client_id`, `redirect_uri`, `response_type=code`, `scope=name email`, `response_mode=form_post`, `state`, `nonce` (40 random characters each) |
| `POST https://appleid.apple.com/auth/token` | `client_id`, `client_secret` (a fresh `ClientSecret`), `code`, `grant_type=authorization_code`, `redirect_uri` |
| `GET https://appleid.apple.com/auth/keys` | None. Fetched on every login, with no cache |

The client secret's header is `alg=ES256` and `kid=APPLE_KEY_ID`. Its claims are `iss=APPLE_TEAM_ID`, `iat`, `exp=iat+300`, `aud=https://appleid.apple.com` and `sub=APPLE_CLIENT_ID`.

## The ID token checks

In order: `alg` is `RS256`, `kid` is one of Apple's keys, the RS256 signature verifies, `iss` is `https://appleid.apple.com`, `aud` is `APPLE_CLIENT_ID`, `exp` is in the future, `nonce` is the login cookie's, and `sub` isn't empty. A wrong `nonce` is `InvalidState`; the others are `Provider`.

## The login cookie

| | |
| --- | --- |
| Name | `apple_login` (`COOKIE`) |
| Holds | The login's `state` and `nonce`, and the session's intended page (`url.intended`) |
| Attributes | Encrypted by the `web` group, `HttpOnly`, `SameSite=None`, `Secure`, `Max-Age=900` |
| Expired by | `forget_login`, on the response to Apple's callback |

`callback` puts the intended page into the new session only when it's on the application's site, as the URL parser reads it (`//host`, backslashes and tabs included).

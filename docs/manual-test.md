# Signing in with a real Apple ID

CI fakes Apple, so it can't show that a browser sends the `apple_login` cookie along on Apple's cross-site POST, or that Apple's real tokens verify. This run does, with the example app at `https://test-socialite.atomesh.io`.

## 1. Apple Developer portal

In **Certificates, Identifiers & Profiles**:

1. An **App ID** with **Sign in with Apple** enabled. It's the primary App ID of the Services ID and the key.
2. A **Services ID**, such as `io.atomesh.test-socialite`, with **Sign in with Apple** enabled. Under **Configure**, choose the App ID, then register:
   - Domain: `test-socialite.atomesh.io`
   - Return URL: `https://test-socialite.atomesh.io/auth/apple/callback`
3. A **Key** with **Sign in with Apple** enabled for that App ID. Download `AuthKey_<Key ID>.p8` (Apple lets you download it once) and note its Key ID.
4. Your Team ID, at the top right of the page or under **Membership details**.

## 2. Start the example app

From the repository:

```sh
cd examples/apple-login
cargo run --example apple-login -- key:generate
```

That creates `examples/apple-login/.env` from `.env.example`, with a new `APP_KEY`. Put the `.p8` file in `examples/apple-login/`, and fill in `.env`, with the Services ID (not the App ID) as the client ID:

```ini
APPLE_CLIENT_ID=io.atomesh.test-socialite
APPLE_TEAM_ID=...
APPLE_KEY_ID=...
APPLE_PRIVATE_KEY=./AuthKey_<Key ID>.p8
```

Git ignores `.env` and `AuthKey_*.p8`. Then start the app, which listens on `127.0.0.1:8000`:

```sh
cargo run --example apple-login
```

The log goes to the terminal. To keep a copy, append `2>&1 | tee /Volumes/T9/tmp/laravel-socialite-apple-run/app.log`. Users live in memory, so restarting the app forgets them, including the name from their first login. Stop it with Ctrl+C.

## 3. Start the tunnel

The tunnel `laravel-socialite-apple-test` was created in your Cloudflare account, and `test-socialite.atomesh.io` is a proxied CNAME to it. It sends `https://test-socialite.atomesh.io` to `http://localhost:8000`. Run it in another terminal:

```sh
cloudflared tunnel --no-autoupdate run --token-file /Volumes/T9/tmp/laravel-socialite-apple-tunnel/token
```

Stop it with Ctrl+C. The app trusts the `X-Forwarded-*` headers that cloudflared sends from `127.0.0.1`, so it builds `https://test-socialite.atomesh.io` URLs.

## 4. Checklist

Open `https://test-socialite.atomesh.io`. Before a **first login**, make Apple forget the app: on the iPhone, **Settings → [your name] → Sign in with Apple** (or **Sign-In & Security** on account.apple.com), choose the app, and **Stop Using Apple ID**. Log out with the dashboard's button between cases.

| Case | Safari macOS | Safari iPhone | Chrome |
| --- | --- | --- | --- |
| First login, sharing your email: the dashboard shows your name | ☐ | ☐ | ☐ |
| Returning login: no name posted, the dashboard keeps the stored one | ☐ | ☐ | ☐ |
| First login with **Hide My Email**: a `privaterelay.appleid.com` address, `is_private_email` true | ☐ | ☐ | ☐ |
| Cancelled login: back on the home page, signed out | ☐ | ☐ | ☐ |
| Return-to page: open `/return-to` signed out, sign in, land back on `/return-to` | ☐ | ☐ | ☐ |

### The log lines to expect

The request lines show the method, status, and path. The `DEBUG` and `INFO` lines carry a `request{…}` prefix, left out here. A successful login logs these, in order:

```text
GET     302  /auth/apple/redirect
DEBUG laravel_socialite_apple: Sending the user to Apple to log in redirect_uri="https://test-socialite.atomesh.io/auth/apple/callback"
DEBUG laravel_socialite_apple: Apple posted the callback login_cookie=true
DEBUG laravel_socialite_apple: The posted state matches the login cookie
DEBUG laravel_socialite_apple: Exchanged the code for Apple's tokens
DEBUG laravel_socialite_apple: Verified Apple's ID token sub="…"
INFO  apple_login::http::handlers::social: Logging in with Apple sub="…" email_verified=true private_email=false name_posted=true
DEBUG laravel_socialite_apple: Expired the login cookie
POST    302  /auth/apple/callback
GET     200  /dashboard
```

How each case differs:

- **First login**: `name_posted=true`, and the dashboard shows the name.
- **Returning login**: `name_posted=false`, and the same `sub` as the first login.
- **Hide My Email**: `private_email=true`.
- **Cancelled login**: after `login_cookie=true`, `Apple posted no code: The login was cancelled.`, then `Expired the login cookie`, `POST 302 /auth/apple/callback`, and `GET 200 /`.
- **Return-to page**: it starts with `GET 302 /return-to`, the redirect line adds `intended="https://test-socialite.atomesh.io/return-to"`, and it ends with `GET 200 /return-to`.

### When a step fails

| What you see | What it means |
| --- | --- |
| `GET 404 /auth/apple/redirect` and a warning naming an `APPLE_*` variable | `.env` lacks that value, or the `.p8` path is wrong. |
| Apple's page says the redirect URL or client is invalid | The Services ID's domain or return URL doesn't match section 1 exactly, or `APPLE_CLIENT_ID` isn't the Services ID. |
| `login_cookie=false`, then `POST 403 /auth/apple/callback` | The browser left `apple_login` off Apple's POST, which is what this run tests, or the login took over 15 minutes. Note the browser and version. |
| `login_cookie=true` but no `state matches`, then a `403` | The posted state belongs to another login, as with two sign-in tabs at once. |
| `ERROR` `Apple refused the token exchange with HTTP 400: {"error":"invalid_client"}` | Apple rejected the client secret: the Team ID, the Key ID, the `.p8` key, or a client ID that isn't the Services ID. |
| `ERROR` `… {"error":"invalid_grant" …}` | The code expired or was used already, or the return URL doesn't match the one the login started with. |
| An `ERROR` about Apple's ID token | Verification failed. Keep the log for a bug report. |

# Signing in with a real Apple ID

CI fakes Apple, so it can't show that a browser sends the `apple_login` cookie along on Apple's cross-site POST, or that Apple's real tokens verify. This run does, with the example app at a fixed HTTPS hostname of your own. The steps use `apple-test.example.com`; put your hostname wherever it appears.

## 1. Apple Developer portal

In **Certificates, Identifiers & Profiles**:

1. An **App ID** with **Sign in with Apple** enabled. It's the primary App ID of the Services ID and the key.
2. A **Services ID**, such as `com.example.web`, with **Sign in with Apple** enabled. Under **Configure**, choose the App ID, then register:
   - Domain: `apple-test.example.com`
   - Return URL: `https://apple-test.example.com/auth/apple/callback`
3. A **Key** with **Sign in with Apple** enabled for that App ID. Download `AuthKey_<Key ID>.p8` (Apple lets you download it once) and note its Key ID.
4. Your Team ID, at the top right of the page or under **Membership details**.

## 2. Start the example app

From the repository:

```sh
cd examples/apple-login
cargo run --example apple-login -- key:generate
```

That creates `examples/apple-login/.env` from `.env.example` with a new `APP_KEY`. Keep the `.p8` file outside the checkout and give only the server access. Set `APPLE_PRIVATE_KEY` to its absolute path. Set `APP_URL` to your public HTTPS origin and `APPLE_CLIENT_ID` to the Services ID.

```ini
APP_URL=https://apple-test.example.com
APPLE_CLIENT_ID=com.example.web
APPLE_TEAM_ID=...
APPLE_KEY_ID=...
APPLE_PRIVATE_KEY=/secure/keys/AuthKey_ABCDE12345.p8
```

Keep `.env` private. Start the app on `127.0.0.1:8000` with the following command.

```sh
cargo run --example apple-login
```

The log goes to the terminal. To keep a copy, append `2>&1 | tee /tmp/apple-login.log`. Users live in memory, so restarting the app forgets them, including the name from their first login. Stop it with Ctrl+C.

## 3. Serve the app at your hostname

Apple redirects only to HTTPS on a real domain and rejects `localhost`, so the app needs a fixed HTTPS hostname that reaches `127.0.0.1:8000`. Any tunnel or reverse proxy that gives you one works. These steps use Cloudflare Tunnel on a domain whose DNS is on Cloudflare. Create the tunnel once:

```sh
cloudflared tunnel login
cloudflared tunnel create apple-test
cloudflared tunnel route dns apple-test apple-test.example.com
```

`login` authorizes `cloudflared` for your Cloudflare account, `create` makes the tunnel and its credentials file, and `route dns` adds a CNAME record from your hostname to the tunnel. Run the tunnel in another terminal while you test:

```sh
cloudflared tunnel run --url http://localhost:8000 apple-test
```

Stop it with Ctrl+C. The app trusts the `X-Forwarded-*` headers that cloudflared sends from `127.0.0.1`, so it builds `https://apple-test.example.com` URLs. A proxy that connects from another address needs that address in `trust_proxies` in `examples/apple-login/main.rs`. Afterwards, `cloudflared tunnel delete apple-test` removes the tunnel, and the CNAME record can go from the Cloudflare dashboard.

## 4. Checklist

Open `https://apple-test.example.com`. Before a **first login**, make Apple forget the app: on the iPhone, **Settings → [your name] → Sign in with Apple** (or **Sign-In & Security** on account.apple.com), choose the app, and **Stop Using Apple ID**. Log out with the dashboard's button between cases.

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
DEBUG laravel_socialite_apple: Sending the user to Apple to log in
DEBUG laravel_socialite_apple: Apple posted the callback login_cookie=true
DEBUG laravel_socialite_apple: The posted state matches the login cookie
INFO  apple_login::http::handlers::social: Logging in with Apple email_verified=true private_email=false name_posted=true
DEBUG laravel_socialite_apple: Expired the login cookie
POST    302  /auth/apple/callback
GET     200  /dashboard
```

How each case differs:

- **First login**: `name_posted=true`, and the dashboard shows the name.
- **Returning login**: `name_posted=false`. Check the original account on the dashboard.
- **Hide My Email**: `private_email=true`.
- **Cancelled login**: after `login_cookie=true`, expect `Expired the login cookie`, `POST 302 /auth/apple/callback`, and `GET 200 /`.
- **Return-to page**: it starts with `GET 302 /return-to`, and ends with `GET 200 /return-to`.

### When a step fails

| What you see | What it means |
| --- | --- |
| `GET 404 /auth/apple/redirect` and a warning naming an `APPLE_*` variable | `.env` lacks that value, or the `.p8` path is wrong. |
| Apple's page says the redirect URL or client is invalid | The Services ID's domain or return URL doesn't match section 1 exactly, or `APPLE_CLIENT_ID` isn't the Services ID. |
| `login_cookie=false`, then `POST 403 /auth/apple/callback` | The browser left `apple_login` off Apple's POST, which is what this run tests, or the login took over 15 minutes. Note the browser and version. |
| `login_cookie=true` but no `state matches`, then a `403` | The posted state belongs to another login, as with two sign-in tabs at once. |
| `Apple refused the token exchange` | Check the Team ID, Key ID, signing key, Services ID and exact registered return URL. Retry with a fresh login because codes expire and work only once. |
| An `ERROR` about Apple's ID token | Verification failed. Report the failing step and status without sharing login URLs, identity data or credentials. |

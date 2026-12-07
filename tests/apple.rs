//! Sign in with Apple from the redirect to the session's identity, with Apple's token and key
//! endpoints faked by `client::fake()`.

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use laravel::foundation::ApplicationBuilder;
use laravel::http::client;
use laravel::http::middleware::PreventRequestForgery;
use laravel::session::Session;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::ValidRequest;
use laravel_socialite_apple::{AppleConfig, AppleServiceProvider, COOKIE, Callback, ClientSecret};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    RSA_PKCS1_SHA256, RsaKeyPair, RsaPublicKeyComponents, UnparsedPublicKey,
};
use serde_json::{Value, json};

const CLIENT_ID: &str = "com.example.web";
const NOW: i64 = 1_800_000_000;

/// TEST ONLY: the throwaway key behind the faked Apple JWKS.
const APPLE_RSA_KEY: &str = include_str!("fixtures/test-only-rsa.pem");

/// The callback an application writes: `auth.login` regenerates the session, and the user goes on
/// to the page they wanted. The identity is flashed for the tests to read.
async fn callback(session: Session, input: ValidRequest<Callback>) -> laravel::Result<Redirect> {
    let user = laravel_socialite_apple::callback(input).await?;
    session.regenerate()?;

    Ok(Redirect::intended(dashboard, ()).with(
        "identity",
        json!({
            "provider": user.provider,
            "id": user.id,
            "name": user.name,
            "verified_email": user.verified_email(),
            "private_email": laravel_socialite_apple::is_private_email(&user),
            "access": user.token.access,
            "refresh": user.token.refresh,
            "expires_at": user.token.expires_at.map(|expires_at| expires_at.as_second()),
        }),
    ))
}

async fn dashboard() -> &'static str {
    "Dashboard"
}

fn configure(private_key: &str) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APPLE_CLIENT_ID", CLIENT_ID),
            ("APPLE_TEAM_ID", "TEAM123456"),
            ("APPLE_KEY_ID", "KEY1234567"),
            ("APPLE_PRIVATE_KEY", private_key),
        ])
        .with_providers(|providers| {
            providers.add(AppleServiceProvider);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/dashboard", dashboard);
                route.get("/auth/apple/redirect", laravel_socialite_apple::redirect);
                route
                    .post("/auth/apple/callback", callback)
                    .without_middleware::<PreventRequestForgery>();
            });
        })
}

/// A throwaway team key as a `.p8` PEM, and its public key.
fn team_key() -> (String, Vec<u8>) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD.encode(pkcs8.as_ref())
    );

    (pem, key.public_key().as_ref().to_vec())
}

fn apple_key() -> RsaKeyPair {
    let body: String = APPLE_RSA_KEY
        .split("-----")
        .nth(2)
        .unwrap()
        .split_whitespace()
        .collect();
    RsaKeyPair::from_pkcs8(&STANDARD.decode(body).unwrap()).unwrap()
}

fn encode(json: &Value) -> String {
    URL_SAFE_NO_PAD.encode(json.to_string())
}

fn decode(part: &str) -> Value {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

fn id_token(claims: &Value) -> String {
    let signing_input = format!(
        "{}.{}",
        encode(&json!({ "alg": "RS256", "kid": "test-kid" })),
        encode(claims)
    );
    let key = apple_key();
    let mut signature = vec![0; key.public().modulus_len()];
    key.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        signing_input.as_bytes(),
        &mut signature,
    )
    .unwrap();

    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// Apple's ID token for the login that asked for `nonce`, sharing a private relay address.
fn claims(nonce: &str) -> Value {
    json!({
        "iss": "https://appleid.apple.com",
        "aud": CLIENT_ID,
        "iat": NOW,
        "exp": NOW + 600,
        "sub": "001234.5f3a.0042",
        "nonce": nonce,
        "nonce_supported": true,
        "email": "ada@privaterelay.appleid.com",
        "email_verified": "true",
        "is_private_email": true,
    })
}

/// Fakes Apple's token endpoint, which issues `id_token`, and its JWKS of the test key.
fn fake_apple(id_token: String) -> client::HttpFake {
    let components = RsaPublicKeyComponents::<Vec<u8>>::from(apple_key().public());

    client::fake()
        .with(
            "appleid.apple.com/auth/token",
            json!({
                "access_token": "a.apple",
                "token_type": "Bearer",
                "expires_in": 3600,
                "refresh_token": "r.apple",
                "id_token": id_token,
            }),
        )
        .with(
            "appleid.apple.com/auth/keys",
            json!({ "keys": [
                { "kty": "EC", "kid": "other-kid", "use": "sig", "alg": "ES256" },
                {
                    "kty": "RSA",
                    "kid": "test-kid",
                    "use": "sig",
                    "alg": "RS256",
                    "n": URL_SAFE_NO_PAD.encode(&components.n),
                    "e": URL_SAFE_NO_PAD.encode(&components.e),
                },
            ] }),
        )
        .prevent_stray_requests()
}

/// Visits the redirect route from a session holding `session`, and returns its response with the
/// authorization URL's query.
async fn start(app: &Application, session: Value) -> (TestResponse, HashMap<String, String>) {
    let response = app.get("/auth/apple/redirect").with_session(session).await;
    let location = response
        .header("location")
        .expect("the redirect has a location");
    let query = serde_urlencoded::from_str(location.split_once('?').unwrap().1).unwrap();

    (response, query)
}

/// Posts Apple's callback the way the browser does: from another site, with the login cookie
/// but not the `SameSite=Lax` session cookie.
async fn post_callback(
    app: &Application,
    started: &TestResponse,
    form: &[(&str, String)],
) -> TestResponse {
    let login = started
        .cookie(COOKIE)
        .expect("the redirect sets the login cookie");

    app.post("/auth/apple/callback")
        .header("sec-fetch-site", "cross-site")
        .cookie(COOKIE, login)
        .form(form)
        .await
}

#[tokio::test]
async fn users_sign_in_with_apple() {
    let (p8, team_public_key) = team_key();
    let app = configure(&p8).create();
    app.travel_to(Timestamp::from_second(NOW).unwrap());
    app.scope(async || {
        let (started, query) = start(&app, json!({})).await;

        assert!(
            started
                .header("location")
                .unwrap()
                .starts_with("https://appleid.apple.com/auth/authorize?")
        );
        assert_eq!(query["client_id"], CLIENT_ID);
        assert_eq!(
            query["redirect_uri"],
            "http://localhost/auth/apple/callback"
        );
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["scope"], "name email");
        assert_eq!(query["response_mode"], "form_post");
        assert_eq!(query["state"].len(), 40);
        assert_eq!(query["nonce"].len(), 40);
        assert!(!query.contains_key("code_challenge"));
        let login_cookie = started
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|cookie| cookie.to_str().ok())
            .find(|cookie| cookie.starts_with(&format!("{COOKIE}=")))
            .expect("the redirect sets the login cookie");
        assert!(
            !login_cookie.contains(&query["state"]),
            "the login cookie is encrypted"
        );
        for attribute in ["HttpOnly", "SameSite=None", "Secure", "Max-Age=900"] {
            assert!(
                login_cookie.contains(attribute),
                "{login_cookie} lacks {attribute}"
            );
        }

        let http = fake_apple(id_token(&claims(&query["nonce"])));
        let user = json!({
            "name": { "firstName": "Ada", "lastName": "Lovelace" },
            "email": "ada@privaterelay.appleid.com",
        });
        let form = [
            ("state", query["state"].clone()),
            ("code", "c0de".to_owned()),
            ("id_token", "posted.but.unused".to_owned()),
            ("user", user.to_string()),
        ];
        post_callback(&app, &started, &form)
            .await
            .assert_redirect_to("/dashboard")
            .assert_session_has(
                "identity",
                json!({
                    "provider": "apple",
                    "id": "001234.5f3a.0042",
                    "name": "Ada Lovelace",
                    "verified_email": "ada@privaterelay.appleid.com",
                    "private_email": true,
                    "access": "a.apple",
                    "refresh": "r.apple",
                    "expires_at": NOW + 3600,
                }),
            )
            .assert_cookie_expired(COOKIE);

        http.assert_sent(|request| {
            let form = request.data();
            let secret = form["client_secret"].as_str().unwrap_or_default();
            let Some((signed, signature)) = secret.rsplit_once('.') else {
                return false;
            };

            request.url() == "https://appleid.apple.com/auth/token"
                && form["client_id"] == CLIENT_ID
                && form["code"] == "c0de"
                && form["grant_type"] == "authorization_code"
                && form["redirect_uri"] == "http://localhost/auth/apple/callback"
                && UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &team_public_key)
                    .verify(
                        signed.as_bytes(),
                        &URL_SAFE_NO_PAD.decode(signature).unwrap(),
                    )
                    .is_ok()
        });

        // Later logins post no `user`, so there is no name.
        let (started, query) = start(&app, json!({})).await;
        let _http = fake_apple(id_token(&claims(&query["nonce"])));
        let form = [
            ("state", query["state"].clone()),
            ("code", "c0de".to_owned()),
        ];
        post_callback(&app, &started, &form)
            .await
            .assert_session_where("identity", |identity: Value| identity["name"].is_null());
    })
    .await;
}

/// Signs in from a session holding `session`, after `change` edits the posted form and the ID
/// token's claims, and `sign` signs those claims.
async fn attempt(
    session: Value,
    change: impl FnOnce(&mut Vec<(&'static str, String)>, &mut Value),
    sign: fn(&Value) -> String,
) -> TestResponse {
    let (p8, _) = team_key();
    let app = configure(&p8).create();
    app.travel_to(Timestamp::from_second(NOW).unwrap());
    app.scope(async || {
        let (started, query) = start(&app, session).await;
        let mut form = vec![
            ("state", query["state"].clone()),
            ("code", "c0de".to_owned()),
        ];
        let mut claims = claims(&query["nonce"]);
        change(&mut form, &mut claims);

        let _http = fake_apple(sign(&claims));
        post_callback(&app, &started, &form).await
    })
    .await
}

#[tokio::test]
async fn a_state_from_another_login_is_refused() {
    attempt(
        json!({}),
        |form, _| form[0].1 = "not-this-login".to_owned(),
        id_token,
    )
    .await
    .assert_status(403)
    .assert_cookie_expired(COOKIE);
}

#[tokio::test]
async fn users_return_to_the_page_they_wanted() {
    let session = json!({ "url": { "intended": "http://localhost/billing?tab=invoices" } });
    attempt(session, |_, _| {}, id_token)
        .await
        .assert_redirect_to("/billing?tab=invoices");
}

#[tokio::test]
async fn an_intended_page_on_another_site_is_ignored() {
    let session = json!({ "url": { "intended": "https://evil.example/phish" } });
    attempt(session, |_, _| {}, id_token)
        .await
        .assert_redirect_to("/dashboard");
}

#[tokio::test]
async fn a_callback_without_the_login_cookie_is_refused() {
    let (p8, _) = team_key();
    let app = configure(&p8).create();
    app.scope(async || {
        let form = [("state", "guessed".to_owned()), ("code", "c0de".to_owned())];
        app.post("/auth/apple/callback")
            .header("sec-fetch-site", "cross-site")
            .form(form)
            .await
            .assert_status(403);
    })
    .await;
}

#[tokio::test]
async fn a_token_for_another_nonce_is_refused() {
    attempt(
        json!({}),
        |_, claims| claims["nonce"] = json!("another-login"),
        id_token,
    )
    .await
    .assert_status(403);
}

#[tokio::test]
async fn a_token_for_another_audience_is_refused() {
    attempt(
        json!({}),
        |_, claims| claims["aud"] = json!("com.example.other"),
        id_token,
    )
    .await
    .assert_status(502);
}

#[tokio::test]
async fn an_expired_token_is_refused() {
    attempt(json!({}), |_, claims| claims["exp"] = json!(NOW), id_token)
        .await
        .assert_status(502);
}

#[tokio::test]
async fn a_token_from_another_issuer_is_refused() {
    attempt(
        json!({}),
        |_, claims| claims["iss"] = json!("https://appleid.example.com"),
        id_token,
    )
    .await
    .assert_status(502);
}

#[tokio::test]
async fn a_tampered_token_is_refused() {
    let forge = |claims: &Value| {
        let signed = id_token(claims);
        let (header, rest) = signed.split_once('.').unwrap();
        let (_, signature) = rest.split_once('.').unwrap();
        let mut forged = claims.clone();
        forged["sub"] = json!("someone-else");
        format!("{header}.{}.{signature}", encode(&forged))
    };
    attempt(json!({}), |_, _| {}, forge)
        .await
        .assert_status(502);
}

#[tokio::test]
async fn a_cancelled_login_is_denied() {
    attempt(
        json!({}),
        |form, _| form[1] = ("error", "user_cancelled_authorize".to_owned()),
        id_token,
    )
    .await
    .assert_status(403);
}

#[tokio::test]
async fn client_secrets_are_es256_jwts_signed_by_the_team_key() {
    let (p8, team_public_key) = team_key();
    let app = configure(&p8).create();
    app.travel_to(Timestamp::from_second(NOW).unwrap());
    app.scope(async || {
        let config = laravel::config().section::<AppleConfig>().clone();
        let key_file =
            std::env::temp_dir().join(format!("apple-team-key-{}.p8", laravel::str::random(8)));
        std::fs::write(&key_file, &p8).unwrap();
        let from_file = AppleConfig {
            private_key: key_file.to_string_lossy().into_owned(),
            ..config.clone()
        };

        for config in [config, from_file] {
            let secret = ClientSecret::mint(&config).unwrap();
            let (signed, signature) = secret.as_str().rsplit_once('.').unwrap();
            let (header, claims) = signed.split_once('.').unwrap();

            assert_eq!(
                decode(header),
                json!({ "alg": "ES256", "kid": "KEY1234567" })
            );
            assert_eq!(
                decode(claims),
                json!({
                    "iss": "TEAM123456",
                    "iat": NOW,
                    "exp": NOW + ClientSecret::LIFETIME,
                    "aud": "https://appleid.apple.com",
                    "sub": CLIENT_ID,
                })
            );
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &team_public_key)
                .verify(
                    signed.as_bytes(),
                    &URL_SAFE_NO_PAD.decode(signature).unwrap(),
                )
                .expect("the team's key signed the secret");
        }
        std::fs::remove_file(key_file).unwrap();
    })
    .await;
}

#[tokio::test]
async fn apple_is_not_found_until_its_key_is_set() {
    configure("")
        .create()
        .get("/auth/apple/redirect")
        .await
        .assert_status(404);
}

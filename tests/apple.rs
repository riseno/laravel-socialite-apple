//! Browser and native sign-in and token revocation with Apple's endpoints faked by `client::fake()`.

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use laravel::auth::social;
use laravel::foundation::ApplicationBuilder;
use laravel::http::middleware::PreventRequestForgery;
use laravel::http::{Method, client};
use laravel::session::Session;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel::validation::ValidRequest;
use laravel_socialite_apple::{
    AppleClient, AppleConfig, AppleServiceProvider, COOKIE, Callback, ClientSecret, Identity,
    RevocationToken, exchange_web_code, is_private_email, native_user, revoke,
};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    RSA_PKCS1_SHA256, RsaKeyPair, RsaPublicKeyComponents, UnparsedPublicKey,
};
use serde_json::{Value, json};

const CLIENT_ID: &str = "com.example.web";
const BUNDLE_ID: &str = "com.example.ios";
const REDIRECT_URI: &str = "https://login.example.com/auth/apple/callback";
const NONCE: &str = "attempt-nonce";
const TOKEN_URL: &str = "https://appleid.apple.com/auth/token";
const KEYS_URL: &str = "https://appleid.apple.com/auth/keys";
const REVOKE_URL: &str = "https://appleid.apple.com/auth/revoke";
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
            "private_email": is_private_email(&user),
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
            ("APP_URL", "http://localhost"),
            ("APPLE_REDIRECT_URI", ""),
            ("APPLE_CLIENT_ID", CLIENT_ID),
            ("APPLE_TEAM_ID", "TEAM123456"),
            ("APPLE_KEY_ID", "KEY1234567"),
            ("APPLE_PRIVATE_KEY", private_key),
        ])
        .with_config(|config, _| {
            let apple = config.section_mut::<AppleConfig>();
            if apple.redirect_uri.as_deref() == Some("") {
                apple.redirect_uri = None;
            }
        })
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
    signed_token(&json!({ "alg": "RS256", "kid": "test-kid" }), claims)
}

fn signed_token(header: &Value, claims: &Value) -> String {
    let signing_input = format!("{}.{}", encode(header), encode(claims));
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

fn native_claims() -> Value {
    let mut payload = claims(NONCE);
    payload["aud"] = json!(BUNDLE_ID);
    payload
}

fn keys(kid: &str) -> Value {
    let components = RsaPublicKeyComponents::<Vec<u8>>::from(apple_key().public());
    json!({ "keys": [
        { "kty": "EC", "kid": "other-kid", "use": "sig", "alg": "ES256" },
        {
            "kty": "RSA",
            "kid": kid,
            "use": "sig",
            "alg": "RS256",
            "n": URL_SAFE_NO_PAD.encode(&components.n),
            "e": URL_SAFE_NO_PAD.encode(&components.e),
        },
    ] })
}

fn tokens(id_token: String) -> Value {
    json!({
        "access_token": "a.apple",
        "token_type": "Bearer",
        "expires_in": 3600,
        "refresh_token": "r.apple",
        "id_token": id_token,
    })
}

fn fake_apple(id_token: String) -> client::HttpFake {
    fake_responses(tokens(id_token), keys("test-kid"))
}

fn fake_responses(
    token_response: impl Into<client::FakeHandler>,
    key_response: impl Into<client::FakeHandler>,
) -> client::HttpFake {
    fake_provider(token_response, key_response, 200)
}

fn fake_provider(
    token_response: impl Into<client::FakeHandler>,
    key_response: impl Into<client::FakeHandler>,
    revoke_response: impl Into<client::FakeHandler>,
) -> client::HttpFake {
    client::fake()
        .with(TOKEN_URL, token_response)
        .with(KEYS_URL, key_response)
        .with(REVOKE_URL, revoke_response)
        .prevent_stray_requests()
}

#[track_caller]
fn assert_requests(http: &client::HttpFake, tokens: usize, keys: usize) {
    assert_traffic(http, tokens, keys, 0);
}

#[track_caller]
fn assert_traffic(http: &client::HttpFake, tokens: usize, keys: usize, revocations: usize) {
    let sent = http.sent();
    let count = |url: &str| sent.iter().filter(|request| request.url() == url).count();
    assert_eq!(count(TOKEN_URL), tokens);
    assert_eq!(count(KEYS_URL), keys);
    assert_eq!(count(REVOKE_URL), revocations);
    assert_eq!(sent.len(), tokens + keys + revocations);
    for request in sent {
        assert!(request.header("x-host-hook").is_none());
        if request.url() == KEYS_URL {
            assert_eq!(request.method(), Method::GET);
            assert!(request.body().is_empty());
        } else {
            assert_eq!(request.method(), Method::POST);
            assert!(request.has_header("content-type", "application/x-www-form-urlencoded"));
        }
    }
}

fn assert_secret(secret: &str, team_public_key: &[u8], client_id: &str) {
    let now = laravel::now().timestamp().as_second();
    let (signed, signature) = secret.rsplit_once('.').unwrap();
    let (header, claims) = signed.split_once('.').unwrap();
    assert_eq!(
        decode(header),
        json!({ "alg": "ES256", "kid": "KEY1234567" })
    );
    assert_eq!(
        decode(claims),
        json!({
            "iss": "TEAM123456",
            "iat": now,
            "exp": now + ClientSecret::LIFETIME,
            "aud": "https://appleid.apple.com",
            "sub": client_id,
        })
    );
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, team_public_key)
        .verify(
            signed.as_bytes(),
            &URL_SAFE_NO_PAD.decode(signature).unwrap(),
        )
        .expect("the team's key signed the secret");
}

fn assert_exchange(
    http: &client::HttpFake,
    team_public_key: &[u8],
    client_id: &str,
    code: &str,
    redirect: Option<&str>,
) {
    let request = http
        .sent()
        .into_iter()
        .find(|request| request.url() == TOKEN_URL && request.data()["code"] == code)
        .expect("Apple received the authorization code");
    let form = request.data();
    assert_eq!(form["client_id"], client_id);
    assert_eq!(form["grant_type"], "authorization_code");
    assert_eq!(
        form.get("redirect_uri").map(|v| v.as_str().unwrap()),
        redirect
    );
    // Inspect the body too. The decoded object collapses duplicate field names.
    assert_eq!(
        url::form_urlencoded::parse(request.body()).count(),
        if redirect.is_some() { 5 } else { 4 }
    );
    assert_secret(
        form["client_secret"].as_str().unwrap(),
        team_public_key,
        client_id,
    );
}

fn test_app(builder: ApplicationBuilder) -> Application {
    let app = builder.create();
    app.travel_to(Timestamp::from_second(NOW).unwrap());
    app
}

#[tokio::test]
async fn web_exchange_uses_the_registered_callback_without_a_session() {
    let (p8, team_public_key) = team_key();
    let app = test_app(
        configure(&p8)
            .with_env("APPLE_REDIRECT_URI", REDIRECT_URI)
            .with_env("APP_URL", "https://confirm.example.com"),
    );
    app.scope(async || {
        let launched = app
            .get("/auth/apple/redirect")
            .header("host", "login.example.com")
            .await;
        let url = launched.header("location").unwrap();
        let launch: HashMap<String, String> =
            serde_urlencoded::from_str(url.split_once('?').unwrap().1).unwrap();
        assert_eq!(launch["redirect_uri"], REDIRECT_URI);

        let payload = claims(&launch["nonce"]);
        let http = fake_apple(id_token(&payload));
        let user = exchange_web_code("web+code&=", &launch["nonce"])
            .await
            .unwrap();
        assert_eq!(user.raw, payload);
        assert!(user.name.is_none());
        assert_eq!(user.verified_email(), Some("ada@privaterelay.appleid.com"));
        assert_requests(&http, 1, 1);
        assert_exchange(
            &http,
            &team_public_key,
            CLIENT_ID,
            "web+code&=",
            Some(&launch["redirect_uri"]),
        );
    })
    .await;
}

#[tokio::test]
async fn native_exchange_works_without_a_web_client_or_redirect() {
    let (p8, team_public_key) = team_key();
    let app = test_app(configure(&p8).with_env("APPLE_CLIENT_ID", ""));
    app.scope(async || {
        let original = native_claims();
        let mut exchanged = original.clone();
        exchanged["email"] = json!("returned@example.com");
        exchanged["email_verified"] = json!(false);
        exchanged["is_private_email"] = json!("false");
        let http = fake_apple(id_token(&exchanged));
        let user = native_user(BUNDLE_ID, &id_token(&original), "ios+code&=", NONCE)
            .await
            .unwrap();
        assert_eq!(user.provider, "apple");
        assert_eq!(user.id, "001234.5f3a.0042");
        assert_eq!(user.raw, exchanged);
        assert!(user.name.is_none());
        assert_eq!(user.email.as_ref().unwrap().address, "returned@example.com");
        assert!(user.verified_email().is_none());
        assert!(!is_private_email(&user));
        assert_eq!(user.token.access, "a.apple");
        assert_eq!(user.token.refresh.as_deref(), Some("r.apple"));
        assert_eq!(user.token.expires_at.unwrap().as_second(), NOW + 3600);
        assert_requests(&http, 1, 2);
        assert_exchange(&http, &team_public_key, BUNDLE_ID, "ios+code&=", None);
    })
    .await;
}

fn assert_redacted(message: &str) {
    for private in [
        "private-marker",
        "001234.5f3a.0042",
        "ada@privaterelay.appleid.com",
        "a.apple",
        "r.apple",
        "eyJ",
        NONCE,
    ] {
        assert!(
            !message.contains(private),
            "Apple diagnostics contained private data"
        );
    }
}

fn rejected(result: Result<Identity, social::Error>, case: &str) -> social::Error {
    let Err(error) = result else {
        panic!("Apple returned a user for {case}");
    };
    assert_redacted(&format!("{error} {error:?}"));
    error
}

#[tokio::test]
async fn standalone_exchange_requires_an_explicit_absolute_https_callback() {
    let (p8, _) = team_key();
    for redirect in [
        None,
        Some(""),
        Some(" "),
        Some("/auth/apple/callback"),
        Some("http://example.com/return"),
        Some("https://"),
        Some("https://bad host/return"),
        Some("https://login.example.com/return#fragment"),
    ] {
        let app = test_app(configure(&p8).with_config(move |config, _| {
            config.section_mut::<AppleConfig>().redirect_uri = redirect.map(str::to_owned);
        }));
        app.scope(async || {
            let http = fake_apple(id_token(&claims(NONCE)));
            rejected(
                exchange_web_code("code", NONCE).await,
                "invalid standalone callback",
            );
            assert_requests(&http, 0, 0);
        })
        .await;
    }
}

#[tokio::test]
async fn incomplete_credentials_are_rejected_before_provider_io() {
    let (p8, _) = team_key();
    let app = test_app(configure(&p8).with_env("APPLE_REDIRECT_URI", REDIRECT_URI));
    app.scope(async || {
        let original = id_token(&native_claims());
        let http = fake_responses(500, 500);
        for blank in ["", "  "] {
            for (bundle, token, code, nonce) in [
                (blank, original.as_str(), "code", NONCE),
                (BUNDLE_ID, blank, "code", NONCE),
                (BUNDLE_ID, &original, blank, NONCE),
                (BUNDLE_ID, &original, "code", blank),
            ] {
                rejected(
                    native_user(bundle, token, code, nonce).await,
                    "incomplete iOS credentials",
                );
            }
            rejected(exchange_web_code(blank, NONCE).await, "blank code");
            rejected(exchange_web_code("code", blank).await, "blank nonce");
        }
        assert_requests(&http, 0, 0);
    })
    .await;

    for missing in [
        "APPLE_TEAM_ID",
        "APPLE_KEY_ID",
        "APPLE_PRIVATE_KEY",
        "APPLE_CLIENT_ID",
    ] {
        let app = test_app(
            configure(&p8)
                .with_env("APPLE_REDIRECT_URI", REDIRECT_URI)
                .with_env(missing, " "),
        );
        app.scope(async || {
            let http = fake_responses(500, 500);
            rejected(exchange_web_code("code", NONCE).await, missing);
            if missing != "APPLE_CLIENT_ID" {
                rejected(
                    native_user(BUNDLE_ID, &id_token(&native_claims()), "code", NONCE).await,
                    missing,
                );
            }
            assert_requests(&http, 0, 0);
        })
        .await;
    }
}

#[tokio::test]
async fn both_native_proofs_require_valid_signed_claims() {
    let app = test_app(configure(&team_key().0));
    app.scope(async || {
        let valid = id_token(&native_claims());
        let mut bad_signature = valid.clone().into_bytes();
        let first = bad_signature.iter().rposition(|b| *b == b'.').unwrap() + 1;
        bad_signature[first] = if bad_signature[first] == b'A' {
            b'B'
        } else {
            b'A'
        };
        let mut cases = vec![
            ("malformed token", "private-marker".to_owned(), 0),
            (
                "bad signature",
                String::from_utf8(bad_signature).unwrap(),
                1,
            ),
        ];
        for (case, header, lookups) in [
            (
                "wrong algorithm",
                json!({"alg": "private-marker", "kid": "test-kid"}),
                0,
            ),
            ("missing key ID", json!({"alg": "RS256"}), 0),
            ("blank key ID", json!({"alg": "RS256", "kid": "  "}), 0),
            (
                "unknown key ID",
                json!({"alg": "RS256", "kid": "private-marker"}),
                1,
            ),
        ] {
            cases.push((case, signed_token(&header, &native_claims()), lookups));
        }
        for (field, value) in [
            ("aud", json!(CLIENT_ID)),
            ("iss", json!("https://private-marker.example.com")),
            ("exp", json!(NOW)),
            ("exp", Value::Null),
            ("nonce", Value::Null),
            ("nonce", json!(format!("{NONCE} "))),
            ("sub", Value::Null),
            ("sub", json!("  ")),
        ] {
            let mut invalid = native_claims();
            if value.is_null() {
                invalid.as_object_mut().unwrap().remove(field);
            } else {
                invalid[field] = value;
            }
            cases.push((field, id_token(&invalid), 1));
        }

        for (case, invalid, lookups) in cases {
            let http = fake_apple(valid.clone());
            rejected(native_user(BUNDLE_ID, &invalid, "code", NONCE).await, case);
            assert_requests(&http, 0, lookups);

            let http = fake_apple(invalid);
            rejected(native_user(BUNDLE_ID, &valid, "code", NONCE).await, case);
            assert_requests(&http, 1, 1 + lookups);
        }

        let mut other = native_claims();
        other["sub"] = json!("001234.5f3a.0042 ");
        let http = fake_apple(id_token(&other));
        rejected(
            native_user(BUNDLE_ID, &valid, "code", NONCE).await,
            "mismatched subjects",
        );
        assert_requests(&http, 1, 2);
    })
    .await;
}

#[tokio::test]
async fn native_exchange_checks_the_current_keys_at_each_stage() {
    let app = test_app(configure(&team_key().0));
    app.scope(async || {
        let original = id_token(&native_claims());
        let grant = tokens(signed_token(
            &json!({"alg": "RS256", "kid": "rotated"}),
            &native_claims(),
        ));
        let rotated = client::sequence()
            .push(keys("test-kid"))
            .push(keys("rotated"));
        let http = fake_responses(grant, rotated);
        native_user(BUNDLE_ID, &original, "code", NONCE)
            .await
            .unwrap();
        assert_requests(&http, 1, 2);

        let incompatible = |field: &str, value: &str| {
            let mut keys = keys("test-kid");
            keys["keys"][1][field] = json!(value);
            keys
        };
        let mut duplicate = keys("test-kid");
        duplicate["keys"][0] = duplicate["keys"][1].clone();
        for failure in [
            duplicate.into(),
            incompatible("kty", "EC").into(),
            incompatible("alg", "RS512").into(),
            incompatible("use", "enc").into(),
            client::failed_connection(),
            client::response().status(503).body("private-marker").into(),
            "private-marker".into(),
            json!({"keys": []}).into(),
            json!({"keys": [{"kty": "RSA", "kid": "test-kid", "n": "!", "e": "AQAB"}]}).into(),
        ] {
            let http = fake_responses(tokens(original.clone()), failure.clone());
            rejected(
                native_user(BUNDLE_ID, &original, "code", NONCE).await,
                "first key lookup",
            );
            assert_requests(&http, 0, 1);

            let responses = client::sequence().push(keys("test-kid")).push(failure);
            let http = fake_responses(tokens(original.clone()), responses);
            rejected(
                native_user(BUNDLE_ID, &original, "code", NONCE).await,
                "second key lookup",
            );
            assert_requests(&http, 1, 2);
        }
    })
    .await;
}

#[tokio::test]
async fn the_original_token_must_still_be_valid_after_the_last_key_lookup() {
    let app = test_app(configure(&team_key().0));
    app.scope(async || {
        let mut original = native_claims();
        original["exp"] = json!(NOW + 1);
        let clock = app.clone();
        let lookups = client::sequence()
            .push(keys("test-kid"))
            .push(move |_: &client::Request| {
                clock.travel_to(Timestamp::from_second(NOW + 1).unwrap());
                keys("test-kid")
            });
        let http = fake_responses(tokens(id_token(&native_claims())), lookups);
        rejected(
            native_user(BUNDLE_ID, &id_token(&original), "code", NONCE).await,
            "expired original proof",
        );
        assert_requests(&http, 1, 2);
    })
    .await;
}

#[tokio::test]
async fn native_email_and_flags_come_from_one_proof_even_when_refresh_is_absent() {
    let app = test_app(configure(&team_key().0));
    app.scope(async || {
        let relay = native_claims();
        let mut returning = relay.clone();
        returning.as_object_mut().unwrap().remove("email");
        returning["email_verified"] = json!(false);
        returning["is_private_email"] = json!(false);
        for original in [&relay, &returning] {
            let mut grant = tokens(id_token(&returning));
            if original == &relay {
                grant["refresh_token"] = json!("  ");
            } else {
                grant.as_object_mut().unwrap().remove("refresh_token");
            }
            let http = fake_responses(grant, keys("test-kid"));
            let user = native_user(BUNDLE_ID, &id_token(original), "code", NONCE)
                .await
                .unwrap();
            assert_eq!(user.raw, *original);
            assert_eq!(user.verified_email(), original["email"].as_str());
            assert_eq!(is_private_email(&user), original == &relay);
            assert_eq!(user.email.is_some(), original == &relay);
            assert_eq!(user.token.access, "a.apple");
            assert!(user.token.refresh.is_none());
            assert_requests(&http, 1, 2);
        }
    })
    .await;
}

#[tokio::test]
async fn invalid_token_responses_are_rejected_without_replay_or_details() {
    let _guard = tracing::subscriber::set_default(CheckAppleTraces);
    let app = test_app(configure(&team_key().0).with_env("APPLE_REDIRECT_URI", REDIRECT_URI));
    app.scope(async || {
        let original = id_token(&native_claims());
        let mut failures = vec![
            client::failed_connection(),
            client::response().status(400).body("private-marker").into(),
            "private-marker".into(),
            json!({"access_token": "private-marker"}).into(),
            json!({"id_token": original}).into(),
        ];
        for field in ["access_token", "id_token"] {
            let mut malformed = tokens(original.clone());
            malformed[field] = json!("  ");
            failures.push(malformed.into());
        }

        for failure in failures {
            let http = fake_responses(failure.clone(), keys("test-kid"));
            rejected(
                exchange_web_code("private-marker", NONCE).await,
                "bad web response",
            );
            assert_requests(&http, 1, 0);

            let http = fake_responses(failure, keys("test-kid"));
            rejected(
                native_user(BUNDLE_ID, &original, "private-marker", NONCE).await,
                "bad native response",
            );
            assert_requests(&http, 1, 1);
        }
        for invalid in [claims("private-marker"), native_claims()] {
            let http = fake_apple(id_token(&invalid));
            rejected(
                exchange_web_code("private-marker", NONCE).await,
                "web nonce or audience mismatch",
            );
            assert_requests(&http, 1, 1);
        }
    })
    .await;
}

fn app_with_host_hook(p8: &str) -> Application {
    test_app(
        configure(p8)
            .with_env("APPLE_REDIRECT_URI", REDIRECT_URI)
            .with_services(|services| {
                services.instance(
                    client::Client::new()
                        .before_sending(|request| request.header("x-host-hook", "active")),
                );
            }),
    )
}

#[tokio::test]
async fn overlapping_exchanges_keep_their_own_client_and_bypass_host_hooks() {
    use std::sync::{Mutex, mpsc};
    use std::time::Duration;

    let (p8, team_public_key) = team_key();
    let app = app_with_host_hook(&p8);
    app.scope(async || {
        {
            let probe = fake_responses(500, 200);
            client::get(KEYS_URL).await.unwrap();
            probe.assert_sent(|request| request.has_header("x-host-hook", "active"));
        }

        // Fakes can answer synchronously. Hold the native exchange open during web confirmation.
        let (entered, wait) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        let paused = Mutex::new(paused);
        let timeout = Duration::from_secs(5);
        let http = fake_responses(
            move |request: &client::Request| {
                if request.data()["code"] == "ios-code" {
                    entered.send(()).unwrap();
                    paused.lock().unwrap().recv_timeout(timeout).unwrap();
                    tokens(id_token(&native_claims()))
                } else {
                    tokens(id_token(&claims("web-nonce")))
                }
            },
            keys("test-kid"),
        );

        let ios_app = app.clone();
        let ios = tokio::task::spawn_blocking(move || {
            tokio::runtime::Handle::current().block_on(ios_app.scope(async || {
                native_user(BUNDLE_ID, &id_token(&native_claims()), "ios-code", NONCE).await
            }))
        });
        wait.recv_timeout(timeout).unwrap();
        let web = exchange_web_code("web-code", "web-nonce").await;
        resume.send(()).unwrap();
        assert_eq!(ios.await.unwrap().unwrap().raw, native_claims());
        assert_eq!(web.unwrap().raw, claims("web-nonce"));
        assert_eq!(
            laravel::config().section::<AppleConfig>().client_id,
            CLIENT_ID
        );
        assert_requests(&http, 2, 3);
        assert_exchange(&http, &team_public_key, BUNDLE_ID, "ios-code", None);
        assert_exchange(
            &http,
            &team_public_key,
            CLIENT_ID,
            "web-code",
            Some(REDIRECT_URI),
        );
    })
    .await;
}

fn assert_revocation(
    http: &client::HttpFake,
    team_public_key: &[u8],
    client_id: &str,
    token: &str,
    hint: &str,
) {
    assert_traffic(http, 0, 0, 1);
    let request = &http.sent()[0];
    let form = request.data();
    assert_eq!(form["client_id"], client_id);
    assert_eq!(form["token_type_hint"], hint);
    assert!(form["token"] == token);
    assert_eq!(url::form_urlencoded::parse(request.body()).count(), 4);
    assert_secret(
        form["client_secret"].as_str().unwrap(),
        team_public_key,
        client_id,
    );
}

#[tokio::test]
async fn revocation_uses_the_issuing_client_and_exact_token_kind() {
    use AppleClient::{Ios, Web};
    use RevocationToken::{Access, Refresh};

    let (p8, team_public_key) = team_key();
    let _guard = tracing::subscriber::set_default(CheckAppleTraces);
    let app = app_with_host_hook(&p8);
    app.scope(async || {
        let value = "private-marker+token&=/";
        for (issued_at, (client, id, token, hint)) in (NOW..).zip([
            (Web, CLIENT_ID, Refresh(value), "refresh_token"),
            (Web, CLIENT_ID, Access(value), "access_token"),
            (Ios(BUNDLE_ID), BUNDLE_ID, Refresh(value), "refresh_token"),
            (Ios(BUNDLE_ID), BUNDLE_ID, Access(value), "access_token"),
        ]) {
            app.travel_to(Timestamp::from_second(issued_at).unwrap());
            let http = fake_responses(500, 500);
            assert_redacted(&format!("{token:?}"));
            revoke(client, token).await.unwrap();
            assert_revocation(&http, &team_public_key, id, value, hint);
        }
    })
    .await;
}

#[tokio::test]
async fn revocation_rejects_blank_values_and_missing_signing_configuration_before_io() {
    use AppleClient::{Ios, Web};
    use RevocationToken::{Access, Refresh};

    let (p8, team_public_key) = team_key();
    let value = "private-marker";
    let app = test_app(configure(&p8));
    app.scope(async || {
        let http = fake_responses(500, 500);
        for blank in ["", "  "] {
            for (client, token) in [
                (Ios(blank), Refresh(value)),
                (Web, Refresh(blank)),
                (Ios(BUNDLE_ID), Access(blank)),
            ] {
                let error = revoke(client, token).await.unwrap_err();
                assert_redacted(&format!("{error} {error:?}"));
            }
        }
        assert_traffic(&http, 0, 0, 0);
    })
    .await;

    for missing in [
        "APPLE_TEAM_ID",
        "APPLE_KEY_ID",
        "APPLE_PRIVATE_KEY",
        "APPLE_CLIENT_ID",
    ] {
        let app = test_app(configure(&p8).with_env(missing, ""));
        app.scope(async || {
            let http = fake_responses(500, 500);
            let error = revoke(Web, Refresh(value)).await.unwrap_err();
            assert_redacted(&format!("{error} {error:?}"));
            assert_traffic(&http, 0, 0, 0);

            let result = revoke(Ios(BUNDLE_ID), Refresh(value)).await;
            if missing == "APPLE_CLIENT_ID" {
                result.unwrap();
                assert_revocation(&http, &team_public_key, BUNDLE_ID, value, "refresh_token");
            } else {
                let error = result.unwrap_err();
                assert_redacted(&format!("{error} {error:?}"));
                assert_traffic(&http, 0, 0, 0);
            }
        })
        .await;
    }
}

#[tokio::test]
async fn only_http_200_confirms_revocation_and_failures_are_never_replayed() {
    let _guard = tracing::subscriber::set_default(CheckAppleTraces);
    let (p8, team_public_key) = team_key();
    let app = test_app(configure(&p8));
    app.scope(async || {
        let value = "private-marker+token&=/";
        for failure in [
            client::failed_connection(),
            client::response().status(202).into(),
            client::response().status(204).into(),
            client::response()
                .status(307)
                .header("location", TOKEN_URL)
                .into(),
            client::response()
                .status(400)
                .json(json!({"error":"invalid_grant", "error_description":"private-marker"}))
                .into(),
            client::response().status(503).body("private-marker").into(),
        ] {
            let http = fake_provider(500, 500, failure);
            let error = revoke(AppleClient::Ios(BUNDLE_ID), RevocationToken::Refresh(value))
                .await
                .unwrap_err();
            assert_redacted(&format!("{error} {error:?}"));
            assert!(matches!(error, social::Error::Provider(_)));
            assert_revocation(&http, &team_public_key, BUNDLE_ID, value, "refresh_token");
        }
    })
    .await;
}

struct CheckAppleTraces;

impl tracing::Subscriber for CheckAppleTraces {
    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        meta.target().starts_with("laravel_socialite_apple")
    }

    fn new_span(&self, attrs: &tracing::span::Attributes<'_>) -> tracing::Id {
        assert_redacted(&format!("{attrs:?}"));
        tracing::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::Id, values: &tracing::span::Record<'_>) {
        assert_redacted(&format!("{values:?}"));
    }

    fn event(&self, event: &tracing::Event<'_>) {
        assert_redacted(&format!("{event:?}"));
    }

    fn record_follows_from(&self, _: &tracing::Id, _: &tracing::Id) {}
    fn enter(&self, _: &tracing::Id) {}
    fn exit(&self, _: &tracing::Id) {}
}

#[tokio::test]
async fn browser_traces_and_errors_omit_login_details() {
    let _guard = tracing::subscriber::set_default(CheckAppleTraces);
    let session = json!({ "url": { "intended": "http://localhost/private-marker" } });
    attempt(session.clone(), |_, _| {}, id_token)
        .await
        .assert_redirect_to("/private-marker");
    let response = attempt(
        session,
        |form, _| form[1] = ("error", "private-marker".to_owned()),
        id_token,
    )
    .await;
    response.assert_status(502).assert_cookie_expired(COOKIE);
    assert_redacted(&response.text());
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
    let login = encrypted_login_cookie(started).split(';').next().unwrap();

    app.post("/auth/apple/callback")
        .header("sec-fetch-site", "cross-site")
        .header("cookie", login)
        .form(form)
        .await
}

fn encrypted_login_cookie(started: &TestResponse) -> &str {
    started
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|cookie| cookie.to_str().ok())
        .find(|cookie| cookie.starts_with(&format!("{COOKIE}=")))
        .expect("the redirect sets the login cookie")
}

#[tokio::test]
async fn a_corrupted_login_cookie_is_refused_before_exchange() {
    let (p8, _) = team_key();
    let app = test_app(configure(&p8));
    app.scope(async || {
        let (started, query) = start(&app, json!({})).await;
        let cookie = encrypted_login_cookie(&started).split(';').next().unwrap();
        let http = fake_apple(id_token(&claims(&query["nonce"])));
        app.post("/auth/apple/callback")
            .header("sec-fetch-site", "cross-site")
            .header("cookie", format!("{cookie}corrupted"))
            .form([("state", query["state"].as_str()), ("code", "c0de")])
            .await
            .assert_status(403);
        assert_requests(&http, 0, 0);
    })
    .await;
}

#[tokio::test]
async fn browser_exchange_still_resolves_relative_callbacks() {
    let (p8, team_public_key) = team_key();
    let app = test_app(
        configure(&p8)
            .with_env("APPLE_REDIRECT_URI", "/auth/apple/callback")
            .with_env("APP_URL", "https://login.example.com"),
    );
    app.scope(async || {
        let (started, query) = start(&app, json!({})).await;
        assert_eq!(query["redirect_uri"], REDIRECT_URI);
        let http = fake_apple(id_token(&claims(&query["nonce"])));
        let form = [
            ("state", query["state"].clone()),
            ("code", "c0de".to_owned()),
        ];
        post_callback(&app, &started, &form)
            .await
            .assert_redirect_to("/dashboard")
            .assert_cookie_expired(COOKIE);
        assert_requests(&http, 1, 1);
        assert_exchange(
            &http,
            &team_public_key,
            CLIENT_ID,
            "c0de",
            Some(REDIRECT_URI),
        );
    })
    .await;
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
        let login_cookie = encrypted_login_cookie(&started);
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

        assert_requests(&http, 1, 1);
        assert_exchange(
            &http,
            &team_public_key,
            CLIENT_ID,
            "c0de",
            Some("http://localhost/auth/apple/callback"),
        );

        // Later logins post no `user`, so there is no name.
        let (started, query) = start(&app, json!({})).await;
        let http = fake_apple(id_token(&claims(&query["nonce"])));
        let form = [
            ("state", query["state"].clone()),
            ("code", "c0de".to_owned()),
        ];
        post_callback(&app, &started, &form)
            .await
            .assert_session_where("identity", |identity: Value| identity["name"].is_null());
        assert_requests(&http, 1, 1);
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

        let http = fake_apple(sign(&claims));
        let response = post_callback(&app, &started, &form).await;
        let exchanges = usize::from(form[0].1 == query["state"] && form[1].0 == "code");
        assert_requests(&http, exchanges, exchanges);
        response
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
        let http = fake_responses(500, 500);
        let form = [("state", "guessed".to_owned()), ("code", "c0de".to_owned())];
        app.post("/auth/apple/callback")
            .header("sec-fetch-site", "cross-site")
            .form(form)
            .await
            .assert_status(403);
        assert_requests(&http, 0, 0);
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
            assert_secret(secret.as_str(), &team_public_key, CLIENT_ID);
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

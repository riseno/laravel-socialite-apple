//! A Laravel app that signs in with Apple the way the README says, to try the crate against Apple
//! itself. `docs/manual-test.md` shows how to run it. The README's setup, routes and callback
//! handler are in it word for word, in the modules a Laravel app keeps them in.
//!
//! Users live in memory until the app stops. With `laravel_socialite_apple=debug` in `LOG_LEVEL`,
//! the log shows each step of a login.

use std::process::ExitCode;

use laravel::prelude::*;

fn main() -> ExitCode {
    Application::configure()
        .with_providers(|providers| {
            providers.add(laravel_socialite_apple::AppleServiceProvider);
        })
        .with_services(|app| {
            app.singleton(async |_| Ok(models::Users::default()));
        })
        .with_auth(|auth, _| {
            auth.session::<models::Users>();
            // Laravel finds the login and home pages in a crate named `app` on its own.
            auth.discover(env!("CARGO_CRATE_NAME"));
        })
        // cloudflared, on this machine, serves the app over HTTPS.
        .with_middleware(|middleware, _| {
            middleware.trust_proxies(["127.0.0.1"]);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                routes::web::routes(route);
                routes::pages(route);
            });
        })
        .run()
}

mod routes {
    use laravel::auth::Authenticate;
    use laravel::prelude::*;

    use crate::http::handlers::{dashboard, login};

    pub mod web {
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
    }

    pub fn pages(route: &mut Router) {
        route.get("/", login::show);
        route.post("/logout", login::logout);
        route.middleware(Authenticate).group(|route| {
            route.get("/dashboard", dashboard::show);
            route.get("/return-to", dashboard::return_to);
        });
    }
}

mod http {
    pub mod handlers {
        use laravel::view::Html;

        pub mod social {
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

            /// The user Apple identified, keeping the name from their first login, which later
            /// logins don't post.
            async fn find_or_create_user(profile: &social::User) -> laravel::Result<Option<User>> {
                let private_email = laravel_socialite_apple::is_private_email(profile);
                tracing::info!(
                    sub = profile.id,
                    email_verified = profile.verified_email().is_some(),
                    private_email,
                    name_posted = profile.name.is_some(),
                    "Logging in with Apple"
                );
                let Some(email) = profile.verified_email() else {
                    return Ok(None);
                };

                let users = laravel::resolve::<crate::models::Users>().await?;
                let mut users = users.0.lock().expect("unpoisoned");
                let user = users.entry(profile.id.clone()).or_insert_with(|| User {
                    id: profile.id.clone(),
                    ..User::default()
                });
                user.name = profile.name.clone().or(user.name.take());
                user.email = email.to_owned();
                user.private_email = private_email;
                user.claims = profile.raw.clone();

                Ok(Some(user.clone()))
            }
        }

        pub mod login {
            use laravel::auth::Auth;
            use laravel::prelude::*;
            use laravel::view::Html;

            use super::{escape, page};
            use crate::models::User;

            #[laravel::auth::page(login)]
            pub async fn show(auth: Auth<User>, session: Session) -> laravel::Result<Html> {
                let status = session
                    .get::<String>("status")
                    .map(|status| format!("<p><strong>{}</strong></p>", escape(&status)))
                    .unwrap_or_default();
                let body = if auth.check().await? {
                    r#"<p>You're signed in. <a href="/dashboard">See who you are</a>.</p>"#
                } else {
                    r#"<p><a href="/auth/apple/redirect">Sign in with Apple</a></p>
                    <p>Or <a href="/return-to">open a page that needs a login</a>: it sends you to
                    sign in, then back to it.</p>"#
                };

                Ok(page("Sign in with Apple", &format!("{status}{body}")))
            }

            pub async fn logout(auth: Auth<User>) -> laravel::Result<Redirect> {
                auth.logout().await?;

                Ok(redirect!(show))
            }
        }

        pub mod dashboard {
            use laravel::prelude::*;
            use laravel::view::Html;

            use super::{escape, page};
            use crate::models::User;

            /// Who Apple says the user is.
            #[laravel::auth::page(home)]
            pub async fn show(Authenticated(user): Authenticated<User>, session: Session) -> Html {
                let name = user
                    .name
                    .as_deref()
                    .unwrap_or("none: Apple posts it on the first login only");
                let rows = [
                    ("sub", user.id.clone()),
                    ("email", user.email.clone()),
                    ("email_verified", user.claims["email_verified"].to_string()),
                    ("is_private_email", user.private_email.to_string()),
                    ("name", name.to_owned()),
                ]
                .map(|(label, value)| {
                    format!("<tr><th>{label}</th><td>{}</td></tr>", escape(&value))
                })
                .concat();
                let claims = serde_json::to_string_pretty(&user.claims).unwrap_or_default();
                let logout = format!(
                    r#"<form method="POST" action="/logout">
                    <input type="hidden" name="_token" value="{}">
                    <button>Log out</button></form>"#,
                    session.token()
                );

                page(
                    "Signed in with Apple",
                    &format!(
                        r#"<table>{rows}</table>
                        <details><summary>ID token claims</summary><pre>{}</pre></details>
                        <p><a href="/return-to">Return-to page</a></p>{logout}"#,
                        escape(&claims)
                    ),
                )
            }

            /// A page that needs a login, which `Authenticate` sends guests from, and
            /// `Redirect::intended` brings them back to.
            pub async fn return_to(Authenticated(user): Authenticated<User>) -> Html {
                page(
                    "Return-to page",
                    &format!(
                        r#"<p>You're back on the page you opened, signed in as {}.</p>
                        <p><a href="/dashboard">See who you are</a></p>"#,
                        escape(&user.id)
                    ),
                )
            }
        }

        fn page(title: &str, body: &str) -> Html {
            Html::raw(format!(
                r#"<!doctype html><meta charset="utf-8">
                <meta name="viewport" content="width=device-width, initial-scale=1">
                <title>{title}</title><h1>{title}</h1>{body}"#
            ))
        }

        fn escape(text: &str) -> String {
            text.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;")
        }
    }
}

mod models {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use laravel::auth::{Authenticatable, UserProvider};
    use laravel::hash::PasswordHash;

    /// An Apple user, as their last login found them.
    #[derive(Clone, Default)]
    pub struct User {
        /// Apple's `sub`, the same on every login.
        pub id: String,
        pub name: Option<String>,
        /// The address Apple verified.
        pub email: String,
        pub private_email: bool,
        /// The ID token's claims.
        pub claims: serde_json::Value,
        pub remember_token: Option<String>,
    }

    impl Authenticatable for User {
        type Id = String;

        fn auth_id(&self) -> String {
            self.id.clone()
        }

        fn auth_password(&self) -> Option<&PasswordHash> {
            None
        }

        fn remember_token(&self) -> Option<&str> {
            self.remember_token.as_deref()
        }
    }

    /// The users who signed in, by `sub`, until the app stops.
    #[derive(Default)]
    pub struct Users(pub Mutex<HashMap<String, User>>);

    impl UserProvider for Users {
        type User = User;

        async fn find(&self, id: &String) -> laravel::Result<Option<User>> {
            Ok(self.0.lock().expect("unpoisoned").get(id).cloned())
        }

        async fn find_for_login(&self, _login: &str) -> laravel::Result<Option<User>> {
            Ok(None)
        }

        async fn update_password(
            &self,
            _user: &User,
            _password: &PasswordHash,
        ) -> laravel::Result<()> {
            Ok(())
        }

        async fn update_remember_token(&self, user: &User, token: &str) -> laravel::Result<()> {
            if let Some(user) = self.0.lock().expect("unpoisoned").get_mut(&user.id) {
                user.remember_token = Some(token.to_owned());
            }
            Ok(())
        }
    }
}

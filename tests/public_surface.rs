use laravel::auth::social::Driver;
use laravel::foundation::ServiceProvider;
use laravel::prelude::{Router, Valid};
use laravel_socialite_apple::{
    Apple, AppleConfig, AppleServiceProvider, Callback, ClientSecret, Identity,
};

fn assert_driver<T: Driver>() {}
fn assert_provider<T: ServiceProvider>() {}

#[test]
fn stub_types_are_public() {
    assert_driver::<Apple>();
    assert_provider::<AppleServiceProvider>();

    let _ = std::any::type_name::<AppleConfig>();
    let _ = std::any::type_name::<Callback>();
    let _ = std::any::type_name::<ClientSecret>();
    let _ = std::any::type_name::<Identity>();
    let _ = ClientSecret::ALG;
    let _ = ClientSecret::mint;
    let _ = laravel_socialite_apple::PROVIDER;
    let _ = laravel_socialite_apple::callback;

    #[allow(unused)]
    fn routes(route: &mut Router) {
        route.get("/auth/apple/redirect", laravel_socialite_apple::redirect);
    }

    // `Valid<Callback>` is the form POST body. The callback returns the social
    // user rather than an HTTP response, so the application's handler logs in.
    #[allow(unused)]
    fn accepts_form(_: Valid<Callback>) {}

    #[allow(unused)]
    fn session_login_consumes(identity: Identity) -> laravel::auth::social::User {
        identity
    }
}

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

use crate::{Apple, PROVIDER, forget_login};

/// Registers [`Apple`] under [`PROVIDER`], and adds [`forget_login`] to the `web` group.
#[derive(Debug, Clone, Copy, Default)]
pub struct AppleServiceProvider;

impl ServiceProvider for AppleServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.social().extend(PROVIDER, |_config| Apple);
        app.middleware().web(|web| {
            web.append(forget_login);
        });
    }
}

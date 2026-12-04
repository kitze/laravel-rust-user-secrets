#![forbid(unsafe_code)]
//! Encrypted per-user BYOK secret vault for Laravel for Rust.
//!
//! Uses byte-exact `v1.<iv>.<tag>.<ciphertext>` (base64url, no padding) AES-256-GCM envelopes
//! with HKDF-SHA256 key derivation (`zts:user-secrets:v1`) compatible with ZTS / Better Auth
//! `secret-box.ts`.
//!
//! Register [`UserSecretsServiceProvider`] in `src/app.rs` to run the `user_secrets` migration
//! and inject [`SecretBox`] or [`UserSecretsStore`] anywhere in your app.

pub mod config;
pub mod models;
pub mod secret_box;
pub mod store;

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

pub use crate::config::UserSecretsConfig;
pub use crate::models::{UserSecret, UserSecretSummary};
pub use crate::secret_box::{
    DecryptedSecret, HKDF_INFO, IV_BYTES, KEY_BYTES, SEALED_VERSION, SecretBox, SecretBoxError,
    TAG_BYTES, decode_configured_key, derive_hkdf_key,
};
pub use crate::store::{
    AI_PROVIDER_KIND_PREFIX, RotationReport, UserSecretError, UserSecretsStore, ai_provider_kind,
    compute_last4,
};

laravel::db::migrations!(fn migrations = "database/migrations");

/// Registers the `user_secrets` migration, [`SecretBox`], and [`UserSecretsStore`] singletons.
pub struct UserSecretsServiceProvider;

impl ServiceProvider for UserSecretsServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());

        app.singleton(async |app| {
            let cfg = app.config().section::<UserSecretsConfig>().clone();
            let app_cfg = &app.config().app;
            let secret_box = SecretBox::from_config(&cfg, app_cfg)?;
            Ok(secret_box)
        });

        app.singleton(async |app| {
            let cfg = app.config().section::<UserSecretsConfig>().clone();
            let secret_box = app.resolve::<SecretBox>().await?;
            Ok(UserSecretsStore::new((*secret_box).clone())
                .with_auto_rotate_on_read(cfg.auto_rotate_on_read))
        });
    }
}

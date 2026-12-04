use std::fmt;

use laravel::config::Section;

/// Configuration for [`crate::SecretBox`] and [`crate::UserSecretsStore`].
///
/// Primary key resolution order:
/// 1. `SECRETS_ENCRYPTION_KEY` (64-char hex or base64 decoding to 32 bytes; also accepts `base64:`).
/// 2. Fallback to `APP_KEY` (derived with HKDF-SHA256 using info `zts:user-secrets:v1`).
/// 3. Fallback to `BETTER_AUTH_SECRET` (derived with the exact same HKDF-SHA256 parameters for
///    seamless ZTS / Better Auth migration).
///
/// Key rotation:
/// - `SECRETS_PREVIOUS_KEYS` (comma-separated) may contain raw 32-byte hex/base64 keys or
///   `hkdf:<secret>` secrets to derive via HKDF-SHA256.
/// - `APP_PREVIOUS_KEYS` and any configured fallback secrets are automatically included as
///   decryption fallbacks so zero-downtime key rotation works out of the box.
#[derive(Clone, Section)]
#[non_exhaustive]
pub struct UserSecretsConfig {
    /// Dedicated 32-byte encryption key (64 hex chars, base64, or `base64:<value>`).
    #[env("SECRETS_ENCRYPTION_KEY")]
    pub encryption_key: Option<String>,

    /// Comma-separated list of previous encryption keys accepted during key rotation.
    /// Entries can be 64-char hex, base64 (32 bytes), `base64:<value>`, or `hkdf:<secret>`.
    #[env("SECRETS_PREVIOUS_KEYS", default = "")]
    pub previous_keys_raw: String,

    /// Optional Better Auth secret (derived via HKDF-SHA256 with `zts:user-secrets:v1`) for
    /// decrypting existing ZTS / Better Auth `user_secrets` rows during or after migration.
    #[env("BETTER_AUTH_SECRET")]
    pub better_auth_secret: Option<String>,

    /// Automatically re-encrypt rows with the primary key when decrypted via a previous key.
    #[env("SECRETS_AUTO_ROTATE_ON_READ", default = false)]
    pub auto_rotate_on_read: bool,
}

impl UserSecretsConfig {
    /// Parses `SECRETS_PREVIOUS_KEYS` into individual non-empty key entries.
    #[must_use]
    pub fn previous_keys(&self) -> Vec<&str> {
        self.previous_keys_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect()
    }
}

impl fmt::Debug for UserSecretsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserSecretsConfig")
            .field(
                "encryption_key",
                &self.encryption_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("previous_keys_count", &self.previous_keys().len())
            .field(
                "better_auth_secret",
                &self.better_auth_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("auto_rotate_on_read", &self.auto_rotate_on_read)
            .finish()
    }
}

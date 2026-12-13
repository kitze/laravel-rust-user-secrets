use std::fmt;

use laravel::db;
use laravel::errors::Status;

use crate::models::UserSecretSummary;
use crate::secret_box::{SecretBox, SecretBoxError};

/// Standard `UserSecret.kind` namespace prefix for BYOK AI provider keys (matches ZTS).
pub const AI_PROVIDER_KIND_PREFIX: &str = "ai-provider:";

const MAX_USER_ID_BYTES: usize = 128;
const MAX_KIND_BYTES: usize = 128;
const MAX_SECRET_BYTES: usize = 16 * 1024;
const ROTATION_BATCH_SIZE: i64 = 500;

/// Builds the canonical ZTS `UserSecret.kind` for an AI provider (e.g. `"ai-provider:openai"`).
#[must_use]
pub fn ai_provider_kind(provider_id: &str) -> String {
    format!("{AI_PROVIDER_KIND_PREFIX}{}", provider_id.trim())
}

/// Safely extracts the last 4 Unicode scalar values of a secret for masked display (`••••1234`).
#[must_use]
pub fn compute_last4(secret: &str) -> String {
    let start = secret
        .char_indices()
        .rev()
        .nth(3)
        .map_or(0, |(index, _)| index);
    secret[start..].to_owned()
}

/// Domain errors returned by [`UserSecretsStore`].
#[derive(Debug, thiserror::Error, Status)]
#[non_exhaustive]
pub enum UserSecretError {
    /// Invalid `user_id`, `kind`, or secret value.
    #[error("Invalid user secret input: {0}")]
    #[status(422)]
    InvalidInput(String),

    /// Cryptographic envelope or key configuration failure.
    #[error(transparent)]
    Crypto(#[from] SecretBoxError),
}

/// Summary of a key-rotation pass over stored `user_secrets` rows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RotationReport {
    /// Total rows inspected.
    pub scanned: u64,
    /// Rows decrypted with a previous key and re-encrypted under the active primary key.
    pub rotated: u64,
    /// Rows already encrypted under the active primary key.
    pub already_current: u64,
    /// Rows that could not be decrypted with any configured key.
    pub failed: u64,
    /// Rows whose compare-and-swap update missed due to a concurrent update or deletion.
    pub conflicted: u64,
}

#[derive(db::FromRow)]
struct CiphertextRow {
    id: i64,
    ciphertext: String,
}

/// Encrypted per-user BYOK secret store backed by the `user_secrets` SQL table.
///
/// Always scopes reads, writes, summaries, and deletes strictly by `(user_id, kind)`.
#[derive(Clone)]
pub struct UserSecretsStore {
    secret_box: SecretBox,
    auto_rotate_on_read: bool,
    #[cfg(test)]
    fail_encrypt_for_test: bool,
}

impl fmt::Debug for UserSecretsStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserSecretsStore")
            .field("secret_box", &self.secret_box)
            .field("auto_rotate_on_read", &self.auto_rotate_on_read)
            .finish()
    }
}

impl UserSecretsStore {
    /// Creates a new store backed by `secret_box`.
    #[must_use]
    pub fn new(secret_box: SecretBox) -> Self {
        Self {
            secret_box,
            auto_rotate_on_read: false,
            #[cfg(test)]
            fail_encrypt_for_test: false,
        }
    }

    #[cfg(test)]
    fn with_fail_encrypt_for_test(mut self, fail: bool) -> Self {
        self.fail_encrypt_for_test = fail;
        self
    }

    fn encrypt_plaintext(&self, plaintext: &str) -> Result<String, SecretBoxError> {
        #[cfg(test)]
        if self.fail_encrypt_for_test {
            return Err(SecretBoxError::Random(
                "simulated CSPRNG failure for test".into(),
            ));
        }
        self.secret_box.encrypt(plaintext)
    }

    /// Enables or disables lazy re-encryption when [`Self::get`] opens a row sealed under a
    /// previous key.
    #[must_use]
    pub fn with_auto_rotate_on_read(mut self, enabled: bool) -> Self {
        self.auto_rotate_on_read = enabled;
        self
    }

    /// Returns a reference to the underlying [`SecretBox`].
    #[must_use]
    pub fn secret_box(&self) -> &SecretBox {
        &self.secret_box
    }

    /// Encrypts and upserts a secret for `(user_id, kind)`, returning ONLY the safe
    /// [`UserSecretSummary`] (`kind`, `last4`, `updated_at`) — never plaintext or ciphertext.
    pub async fn upsert(
        &self,
        user_id: &str,
        kind: &str,
        plaintext: &str,
    ) -> laravel::Result<UserSecretSummary> {
        let user_id = validate_user_id(user_id)?;
        let kind = validate_kind(kind)?;
        let plaintext = validate_secret(plaintext)?;

        let ciphertext = self
            .secret_box
            .encrypt(plaintext)
            .map_err(UserSecretError::from)?;
        // Never leak full plaintext into the unencrypted `last4` summary column for <=4-char secrets.
        let last4 = if plaintext.chars().take(5).count() <= 4 {
            String::new()
        } else {
            compute_last4(plaintext)
        };
        let now = laravel::now().timestamp();

        db::query!(
            "INSERT INTO user_secrets (user_id, kind, ciphertext, last4, created_at, updated_at)
             VALUES ({user_id}, {kind}, {ciphertext}, {last4}, {now}, {now})
             ON CONFLICT (user_id, kind)
             DO UPDATE SET
               ciphertext = excluded.ciphertext,
               last4 = excluded.last4,
               updated_at = excluded.updated_at"
        )
        .insert()
        .await?;

        tracing::info!(user_id, kind, "Upserted encrypted user secret");

        Ok(UserSecretSummary {
            kind: kind.to_owned(),
            last4,
            updated_at: now,
        })
    }

    /// Retrieves and decrypts the secret for `(user_id, kind)`, or `Ok(None)` if not set.
    ///
    /// When `auto_rotate_on_read` is enabled and the stored row was encrypted under a previous
    /// key, this transparently re-encrypts the row with the active primary key.
    pub async fn get(&self, user_id: &str, kind: &str) -> laravel::Result<Option<String>> {
        let user_id = validate_user_id(user_id)?;
        let kind = validate_kind(kind)?;

        let Some(row) = db::query!(
            "SELECT id, ciphertext FROM user_secrets WHERE user_id = {user_id} AND kind = {kind}"
        )
        .select_one_as::<CiphertextRow>()
        .await?
        else {
            return Ok(None);
        };

        let decrypted = self
            .secret_box
            .decrypt_with_status(&row.ciphertext)
            .map_err(UserSecretError::from)?;

        if self.auto_rotate_on_read && decrypted.needs_reencryption {
            let reencrypted = match self.encrypt_plaintext(decrypted.as_str()) {
                Ok(value) => value,
                Err(err) => {
                    tracing::warn!(
                        user_id,
                        kind,
                        error = %err,
                        "Failed to prepare auto-rotated user secret"
                    );
                    return Ok(Some(decrypted.into_plaintext()));
                }
            };
            let now = laravel::now().timestamp();
            let row_id = row.id;
            let old_ciphertext = &row.ciphertext;
            // Optimistic CAS prevents overwriting a concurrent `upsert` with stale plaintext.
            match db::query!(
                "UPDATE user_secrets
                 SET ciphertext = {reencrypted}, updated_at = {now}
                 WHERE id = {row_id} AND ciphertext = {old_ciphertext}"
            )
            .update()
            .await
            {
                Ok(updated) if updated > 0 => {
                    tracing::info!(user_id, kind, "Auto-rotated user secret to primary key");
                }
                Ok(_) => {
                    tracing::debug!(
                        user_id,
                        kind,
                        "Skipped auto-rotation because secret changed concurrently"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        user_id,
                        kind,
                        error = %err,
                        "Failed to persist auto-rotated user secret"
                    );
                }
            }
        }

        Ok(Some(decrypted.into_plaintext()))
    }

    /// Deletes the secret for `(user_id, kind)`. Returns `true` if a row was removed.
    pub async fn delete(&self, user_id: &str, kind: &str) -> laravel::Result<bool> {
        let user_id = validate_user_id(user_id)?;
        let kind = validate_kind(kind)?;

        let deleted =
            db::query!("DELETE FROM user_secrets WHERE user_id = {user_id} AND kind = {kind}")
                .delete()
                .await?;

        if deleted > 0 {
            tracing::info!(user_id, kind, "Deleted user secret");
        }

        Ok(deleted > 0)
    }

    /// Lists safe summaries (`kind`, `last4`, `updated_at`) for `user_id`, ordered by `kind ASC`.
    ///
    /// Never selects or decrypts `ciphertext`. Pass `kind_prefix` (e.g. `Some("ai-provider:")`)
    /// to scope summaries to a namespace prefix.
    pub async fn list_summaries(
        &self,
        user_id: &str,
        kind_prefix: Option<&str>,
    ) -> laravel::Result<Vec<UserSecretSummary>> {
        let user_id = validate_user_id(user_id)?;

        match kind_prefix.filter(|p| !p.is_empty()) {
            Some(prefix) => {
                let pattern = format!("{}%", escape_like_prefix(prefix));
                let mut summaries = db::query!(
                    "SELECT kind, last4, updated_at
                     FROM user_secrets
                     WHERE user_id = {user_id} AND kind LIKE {pattern} ESCAPE '!'
                     ORDER BY kind ASC"
                )
                .select_as::<UserSecretSummary>()
                .await?;
                // SQLite `LIKE` is ASCII case-insensitive by default, while PostgreSQL `LIKE` is
                // case-sensitive; apply exact case-sensitive filtering consistently across backends.
                summaries.retain(|summary| summary.kind.starts_with(prefix));
                Ok(summaries)
            }
            None => {
                db::query!(
                    "SELECT kind, last4, updated_at
                     FROM user_secrets
                     WHERE user_id = {user_id}
                     ORDER BY kind ASC"
                )
                .select_as::<UserSecretSummary>()
                .await
            }
        }
    }

    /// Re-encrypts all secrets belonging to `user_id` that were sealed with a previous key,
    /// scanning in bounded keyset batches.
    pub async fn rotate_for_user(&self, user_id: &str) -> laravel::Result<RotationReport> {
        let user_id = validate_user_id(user_id)?;
        self.rotate_batches(Some(user_id)).await
    }

    /// Re-encrypts all secrets across the `user_secrets` table that were sealed with a previous key,
    /// scanning in bounded keyset batches.
    pub async fn rotate_all(&self) -> laravel::Result<RotationReport> {
        self.rotate_batches(None).await
    }

    async fn rotate_batches(&self, user_id: Option<&str>) -> laravel::Result<RotationReport> {
        let mut report = RotationReport::default();
        let mut last_id: Option<i64> = None;

        loop {
            let rows = match (user_id, last_id) {
                (Some(uid), None) => {
                    db::query!(
                        "SELECT id, ciphertext
                         FROM user_secrets
                         WHERE user_id = {uid}
                         ORDER BY id ASC
                         LIMIT {ROTATION_BATCH_SIZE}"
                    )
                    .select_as::<CiphertextRow>()
                    .await?
                }
                (Some(uid), Some(cursor)) => {
                    db::query!(
                        "SELECT id, ciphertext
                         FROM user_secrets
                         WHERE user_id = {uid} AND id > {cursor}
                         ORDER BY id ASC
                         LIMIT {ROTATION_BATCH_SIZE}"
                    )
                    .select_as::<CiphertextRow>()
                    .await?
                }
                (None, None) => {
                    db::query!(
                        "SELECT id, ciphertext
                         FROM user_secrets
                         ORDER BY id ASC
                         LIMIT {ROTATION_BATCH_SIZE}"
                    )
                    .select_as::<CiphertextRow>()
                    .await?
                }
                (None, Some(cursor)) => {
                    db::query!(
                        "SELECT id, ciphertext
                         FROM user_secrets
                         WHERE id > {cursor}
                         ORDER BY id ASC
                         LIMIT {ROTATION_BATCH_SIZE}"
                    )
                    .select_as::<CiphertextRow>()
                    .await?
                }
            };

            if rows.is_empty() {
                break;
            }
            if let Some(last) = rows.last() {
                last_id = Some(last.id);
            }
            self.rotate_rows_into(rows, &mut report).await?;
        }

        if report.rotated > 0 || report.failed > 0 || report.conflicted > 0 {
            tracing::info!(
                scanned = report.scanned,
                rotated = report.rotated,
                already_current = report.already_current,
                failed = report.failed,
                conflicted = report.conflicted,
                "Finished encrypted user secrets rotation pass"
            );
        }

        Ok(report)
    }

    async fn rotate_rows_into(
        &self,
        rows: Vec<CiphertextRow>,
        report: &mut RotationReport,
    ) -> laravel::Result<()> {
        for row in rows {
            report.scanned += 1;
            let decrypted = match self.secret_box.decrypt_with_status(&row.ciphertext) {
                Ok(d) => d,
                Err(err) => {
                    report.failed += 1;
                    tracing::warn!(
                        row_id = row.id,
                        error = %err,
                        "Skipping undecryptable user secret during key rotation"
                    );
                    continue;
                }
            };

            if decrypted.needs_reencryption {
                let fresh = self
                    .encrypt_plaintext(decrypted.as_str())
                    .map_err(UserSecretError::from)?;
                let now = laravel::now().timestamp();
                let row_id = row.id;
                let old_ciphertext = &row.ciphertext;
                // Optimistic CAS prevents overwriting a concurrent `upsert` with stale plaintext.
                let updated = db::query!(
                    "UPDATE user_secrets
                     SET ciphertext = {fresh}, updated_at = {now}
                     WHERE id = {row_id} AND ciphertext = {old_ciphertext}"
                )
                .update()
                .await?;
                if updated > 0 {
                    report.rotated += 1;
                } else {
                    report.conflicted += 1;
                }
            } else {
                report.already_current += 1;
            }
        }

        Ok(())
    }
}

fn validate_user_id(raw: &str) -> Result<&str, UserSecretError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_USER_ID_BYTES {
        return Err(UserSecretError::InvalidInput(format!(
            "user_id must be 1..={MAX_USER_ID_BYTES} bytes"
        )));
    }
    Ok(trimmed)
}

fn validate_kind(raw: &str) -> Result<&str, UserSecretError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_KIND_BYTES {
        return Err(UserSecretError::InvalidInput(format!(
            "kind must be 1..={MAX_KIND_BYTES} bytes"
        )));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(UserSecretError::InvalidInput(
            "kind must not contain control characters".into(),
        ));
    }
    Ok(trimmed)
}

fn validate_secret(raw: &str) -> Result<&str, UserSecretError> {
    if raw.is_empty() || raw.len() > MAX_SECRET_BYTES {
        return Err(UserSecretError::InvalidInput(format!(
            "secret value must be 1..={MAX_SECRET_BYTES} bytes"
        )));
    }
    Ok(raw)
}

fn escape_like_prefix(prefix: &str) -> String {
    let mut escaped = String::with_capacity(prefix.len());
    for ch in prefix.chars() {
        match ch {
            '!' | '%' | '_' => {
                escaped.push('!');
                escaped.push(ch);
            }
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use laravel::testing::prelude::*;

    use super::*;
    use crate::UserSecretsServiceProvider;

    fn unit_test_app() -> Application {
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_envs([
                ("DB_CONNECTION", "sqlite"),
                ("DATABASE_URL", "sqlite::memory:"),
                (
                    "SECRETS_ENCRYPTION_KEY",
                    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
                ),
            ])
            .with_providers(|providers| {
                providers.add(UserSecretsServiceProvider);
            })
            .refresh_database()
            .create()
    }

    #[test]
    fn compute_last4_handles_boundaries_unicode_and_large_inputs() {
        assert_eq!(compute_last4(""), "");
        assert_eq!(compute_last4("a"), "a");
        assert_eq!(compute_last4("abc"), "abc");
        assert_eq!(compute_last4("abcd"), "abcd");
        assert_eq!(compute_last4("abcde"), "bcde");
        assert_eq!(compute_last4("🔑αβγδ"), "αβγδ");
        assert_eq!(compute_last4("🔑€£"), "🔑€£");

        let large = format!("{}WXYZ", "x".repeat(16 * 1024));
        assert_eq!(compute_last4(&large), "WXYZ");
    }

    #[laravel::test(app = unit_test_app)]
    async fn auto_rotate_encrypt_failure_still_returns_plaintext_and_preserves_row(
        _app: Application,
    ) -> laravel::Result<()> {
        let primary = [1_u8; 32];
        let old = [2_u8; 32];
        let old_box = SecretBox::new(old);
        let old_ct = old_box.encrypt("sk-legacy-read-fallback-1234").unwrap();
        let now = laravel::now().timestamp();

        db::query!(
            "INSERT INTO user_secrets (user_id, kind, ciphertext, last4, created_at, updated_at)
             VALUES ('u_read_fail', 'ai-provider:openai', {old_ct}, '1234', {now}, {now})"
        )
        .insert()
        .await?;

        let failing_store = UserSecretsStore::new(SecretBox::with_previous_keys(primary, [old]))
            .with_auto_rotate_on_read(true)
            .with_fail_encrypt_for_test(true);

        // Read succeeds despite simulated re-encryption failure, leaving the stored row intact.
        let value = failing_store.get("u_read_fail", "ai-provider:openai").await?;
        assert_eq!(value.as_deref(), Some("sk-legacy-read-fallback-1234"));

        let stored_ct: String = db::query!(
            "SELECT ciphertext FROM user_secrets WHERE user_id = 'u_read_fail' AND kind = 'ai-provider:openai'"
        )
        .scalar()
        .await?
        .expect("row");
        assert_eq!(stored_ct, old_ct);

        // Explicit batch rotation still propagates encryption errors.
        let err = failing_store.rotate_all().await;
        assert!(err.is_err());

        Ok(())
    }

    #[laravel::test(app = unit_test_app)]
    async fn rotation_cas_miss_increments_conflicted_and_preserves_concurrent_write(
        _app: Application,
    ) -> laravel::Result<()> {
        let primary = [1_u8; 32];
        let old = [2_u8; 32];
        let old_box = SecretBox::new(old);
        let old_ct = old_box.encrypt("sk-stale-snapshot-1111").unwrap();
        let now = laravel::now().timestamp();

        db::query!(
            "INSERT INTO user_secrets (id, user_id, kind, ciphertext, last4, created_at, updated_at)
             VALUES (42, 'u_cas', 'ai-provider:openai', {old_ct}, '1111', {now}, {now})"
        )
        .insert()
        .await?;

        let store = UserSecretsStore::new(SecretBox::with_previous_keys(primary, [old]));

        // Simulate another request overwriting the row after the batch SELECT captured `old_ct`.
        store
            .upsert("u_cas", "ai-provider:openai", "sk-concurrent-newer-9999")
            .await?;

        let mut report = RotationReport::default();
        store
            .rotate_rows_into(
                vec![CiphertextRow {
                    id: 42,
                    ciphertext: old_ct,
                }],
                &mut report,
            )
            .await?;

        assert_eq!(report.scanned, 1);
        assert_eq!(report.rotated, 0);
        assert_eq!(report.already_current, 0);
        assert_eq!(report.failed, 0);
        assert_eq!(report.conflicted, 1);
        assert_eq!(
            report.scanned,
            report.rotated + report.already_current + report.failed + report.conflicted
        );

        // Concurrent write remains intact.
        assert_eq!(
            store.get("u_cas", "ai-provider:openai").await?.as_deref(),
            Some("sk-concurrent-newer-9999")
        );

        Ok(())
    }
}

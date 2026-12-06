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
    let chars: Vec<char> = secret.chars().collect();
    let start = chars.len().saturating_sub(4);
    chars[start..].iter().collect()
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
        }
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
            let reencrypted = self
                .secret_box
                .encrypt(decrypted.as_str())
                .map_err(UserSecretError::from)?;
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
                db::query!(
                    "SELECT kind, last4, updated_at
                     FROM user_secrets
                     WHERE user_id = {user_id} AND kind LIKE {pattern} ESCAPE '!'
                     ORDER BY kind ASC"
                )
                .select_as::<UserSecretSummary>()
                .await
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
        let mut report = RotationReport::default();
        let mut last_id: i64 = 0;

        loop {
            let rows = db::query!(
                "SELECT id, ciphertext
                 FROM user_secrets
                 WHERE user_id = {user_id} AND id > {last_id}
                 ORDER BY id ASC
                 LIMIT {ROTATION_BATCH_SIZE}"
            )
            .select_as::<CiphertextRow>()
            .await?;

            if rows.is_empty() {
                break;
            }
            if let Some(last) = rows.last() {
                last_id = last.id;
            }
            self.rotate_rows_into(rows, &mut report).await?;
        }

        if report.rotated > 0 {
            tracing::info!(
                scanned = report.scanned,
                rotated = report.rotated,
                "Rotated encrypted user secrets to primary key"
            );
        }

        Ok(report)
    }

    /// Re-encrypts all secrets across the `user_secrets` table that were sealed with a previous key,
    /// scanning in bounded keyset batches.
    pub async fn rotate_all(&self) -> laravel::Result<RotationReport> {
        let mut report = RotationReport::default();
        let mut last_id: i64 = 0;

        loop {
            let rows = db::query!(
                "SELECT id, ciphertext
                 FROM user_secrets
                 WHERE id > {last_id}
                 ORDER BY id ASC
                 LIMIT {ROTATION_BATCH_SIZE}"
            )
            .select_as::<CiphertextRow>()
            .await?;

            if rows.is_empty() {
                break;
            }
            if let Some(last) = rows.last() {
                last_id = last.id;
            }
            self.rotate_rows_into(rows, &mut report).await?;
        }

        if report.rotated > 0 {
            tracing::info!(
                scanned = report.scanned,
                rotated = report.rotated,
                "Rotated encrypted user secrets to primary key"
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
                    .secret_box
                    .encrypt(decrypted.as_str())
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
                    report.already_current += 1;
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

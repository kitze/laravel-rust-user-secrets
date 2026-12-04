use laravel::db::FromRow;
use laravel::model::model;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

/// Internal database row representation for `user_secrets`.
///
/// `ciphertext` is skipped during serialization so raw database models can never accidentally leak
/// encrypted blobs to JSON/Inertia responses. Prefer [`UserSecretSummary`] for UI/API responses.
#[model(table = "user_secrets")]
pub struct UserSecret {
    pub id: i64,
    pub user_id: String,
    pub kind: String,
    #[serde(skip)]
    pub ciphertext: String,
    pub last4: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Safe public summary of a stored user secret.
///
/// Contains ONLY `kind`, `last4`, and `updated_at` — never plaintext or ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct UserSecretSummary {
    pub kind: String,
    pub last4: String,
    pub updated_at: Timestamp,
}

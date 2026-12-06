use std::fmt;
use std::sync::Arc;

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{AeadInOut, KeyInit, Nonce, Tag};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use laravel::config::app::App;
use laravel::errors::Status;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::config::UserSecretsConfig;

/// Envelope version prefix matching ZTS / Better Auth `secret-box.ts`.
pub const SEALED_VERSION: &str = "v1";

/// HKDF-SHA256 info label matching ZTS `secret-box.ts` (`zts:user-secrets:v1`).
pub const HKDF_INFO: &str = "zts:user-secrets:v1";

/// AES-256-GCM nonce length in bytes (96-bit IV).
pub const IV_BYTES: usize = 12;

/// AES-256-GCM authentication tag length in bytes (128-bit tag).
pub const TAG_BYTES: usize = 16;

/// AES-256 key length in bytes.
pub const KEY_BYTES: usize = 32;

/// Errors returned by [`SecretBox`] encryption, decryption, or key configuration.
#[derive(Debug, thiserror::Error, Status)]
#[non_exhaustive]
pub enum SecretBoxError {
    /// Missing or invalid encryption key configuration.
    #[error("Secret-box configuration error: {0}")]
    #[status(500)]
    Config(String),

    /// Malformed envelope or empty plaintext.
    #[error("Invalid sealed secret format: {0}")]
    #[status(422)]
    Format(String),

    /// Ciphertext authentication tag verification failed (wrong key or tampered data).
    #[error("Secret authentication failed.")]
    #[status(422)]
    Authentication,

    /// Operating system CSPRNG failure when generating an IV.
    #[error("Failed to generate cryptographic nonce: {0}")]
    #[status(500)]
    Random(String),
}

/// Decrypted plaintext paired with whether a previous (rotated) key was needed to open it.
#[derive(Clone, PartialEq, Eq)]
pub struct DecryptedSecret {
    plaintext: Zeroizing<String>,
    /// `true` when decrypted with a previous key and eligible for re-encryption under the primary key.
    pub needs_reencryption: bool,
}

impl DecryptedSecret {
    /// Returns the decrypted plaintext secret.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.plaintext.as_str()
    }

    /// Consumes the wrapper and returns the owned plaintext string.
    #[must_use]
    pub fn into_plaintext(self) -> String {
        (*self.plaintext).clone()
    }
}

impl fmt::Debug for DecryptedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedSecret")
            .field("plaintext", &"[REDACTED]")
            .field("needs_reencryption", &self.needs_reencryption)
            .finish()
    }
}

/// Decodes a configured 32-byte key from 64-character hex, standard base64, `base64:<value>`,
/// or base64url.
///
/// Matches ZTS `decodeConfiguredKey` (`/^[\da-f]{64}$/iu` -> hex, else base64) while also
/// accepting Laravel's `base64:...` prefix convention.
pub fn decode_configured_key(
    configured_key: &str,
) -> Result<Zeroizing<[u8; KEY_BYTES]>, SecretBoxError> {
    let trimmed = configured_key.trim();
    if trimmed.is_empty() {
        return Err(SecretBoxError::Config(
            "encryption key must not be empty".into(),
        ));
    }

    let decoded = if let Some(b64) = trimmed.strip_prefix("base64:") {
        decode_base64_flexible(b64.trim())
    } else if trimmed.len() == KEY_BYTES * 2 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(trimmed)
            .map_err(|err| SecretBoxError::Config(format!("invalid hex key: {err}")))
    } else {
        decode_base64_flexible(trimmed)
    }?;

    let decoded = Zeroizing::new(decoded);
    if decoded.len() != KEY_BYTES {
        return Err(SecretBoxError::Config(format!(
            "SECRETS_ENCRYPTION_KEY must decode to exactly {KEY_BYTES} bytes (got {})",
            decoded.len()
        )));
    }

    let mut key = Zeroizing::new([0_u8; KEY_BYTES]);
    key.copy_from_slice(&decoded);
    Ok(key)
}

fn decode_base64_flexible(input: &str) -> Result<Vec<u8>, SecretBoxError> {
    STANDARD
        .decode(input)
        .or_else(|_| STANDARD_NO_PAD.decode(input))
        .or_else(|_| URL_SAFE_NO_PAD.decode(input))
        .or_else(|_| URL_SAFE.decode(input))
        .map_err(|_| {
            SecretBoxError::Config(
                "SECRETS_ENCRYPTION_KEY must be 64 hex chars or base64 decoding to 32 bytes".into(),
            )
        })
}

/// Derives a 32-byte AES-256-GCM key via HKDF-SHA256 with empty salt and info
/// `"zts:user-secrets:v1"`.
///
/// Byte-exact equivalent of Node.js:
/// `hkdfSync("sha256", secret, Buffer.alloc(0), "zts:user-secrets:v1", 32)`.
pub fn derive_hkdf_key(secret: &str) -> Result<Zeroizing<[u8; KEY_BYTES]>, SecretBoxError> {
    if secret.is_empty() {
        return Err(SecretBoxError::Config(
            "HKDF secret input must not be empty".into(),
        ));
    }

    let hk = Hkdf::<Sha256>::new(Some(&[]), secret.as_bytes());
    let mut okm = Zeroizing::new([0_u8; KEY_BYTES]);
    hk.expand(HKDF_INFO.as_bytes(), &mut *okm)
        .map_err(|_| SecretBoxError::Config("HKDF key derivation failed".into()))?;
    Ok(okm)
}

/// AES-256-GCM authenticated encryption box using ZTS's `v1.<iv>.<tag>.<ciphertext>` envelope
/// (base64url, no padding) with zero-downtime key rotation support.
#[derive(Clone)]
pub struct SecretBox {
    primary: Arc<Zeroizing<[u8; KEY_BYTES]>>,
    previous: Arc<[Zeroizing<[u8; KEY_BYTES]>]>,
}

impl fmt::Debug for SecretBox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBox")
            .field("primary", &"[REDACTED]")
            .field("previous_keys_count", &self.previous.len())
            .finish()
    }
}

impl SecretBox {
    /// Creates a [`SecretBox`] from a raw 32-byte AES-256 key.
    #[must_use]
    pub fn new(key: [u8; KEY_BYTES]) -> Self {
        Self {
            primary: Arc::new(Zeroizing::new(key)),
            previous: Arc::from([]),
        }
    }

    /// Creates a [`SecretBox`] from a raw byte slice, verifying it is exactly 32 bytes.
    pub fn from_slice(key: &[u8]) -> Result<Self, SecretBoxError> {
        if key.len() != KEY_BYTES {
            return Err(SecretBoxError::Config(format!(
                "Secret-box key must be {KEY_BYTES} bytes (got {})",
                key.len()
            )));
        }
        let mut buf = [0_u8; KEY_BYTES];
        buf.copy_from_slice(key);
        Ok(Self::new(buf))
    }

    /// Creates a [`SecretBox`] by deriving a 32-byte key from `secret` via HKDF-SHA256
    /// (`info = "zts:user-secrets:v1"`), matching ZTS `BETTER_AUTH_SECRET` derivation.
    pub fn from_hkdf_secret(secret: &str) -> Result<Self, SecretBoxError> {
        let key = derive_hkdf_key(secret)?;
        Ok(Self {
            primary: Arc::new(key),
            previous: Arc::from([]),
        })
    }

    /// Creates a [`SecretBox`] with a primary key and ordered previous keys for rotation.
    ///
    /// Encryption always uses `primary`. Decryption tries `primary` first, then each previous key
    /// in order.
    #[must_use]
    pub fn with_previous_keys(
        primary: [u8; KEY_BYTES],
        previous: impl IntoIterator<Item = [u8; KEY_BYTES]>,
    ) -> Self {
        let mut prev_keys: Vec<Zeroizing<[u8; KEY_BYTES]>> = Vec::new();
        for key in previous {
            if key != primary && !prev_keys.iter().any(|existing| **existing == key) {
                prev_keys.push(Zeroizing::new(key));
            }
        }
        Self {
            primary: Arc::new(Zeroizing::new(primary)),
            previous: Arc::from(prev_keys),
        }
    }

    /// Builds a [`SecretBox`] from [`UserSecretsConfig`] and Laravel's [`App`] config section.
    ///
    /// Primary key resolution:
    /// 1. `SECRETS_ENCRYPTION_KEY` (decoded directly as 32-byte hex or base64).
    /// 2. `APP_KEY` (derived via HKDF-SHA256 with `"zts:user-secrets:v1"`).
    /// 3. `BETTER_AUTH_SECRET` (derived via HKDF-SHA256 with `"zts:user-secrets:v1"`).
    ///
    /// Fallback decryption keys (for rotation & ZTS migration):
    /// - `SECRETS_PREVIOUS_KEYS` (raw 32-byte keys or `hkdf:<secret>` entries).
    /// - `BETTER_AUTH_SECRET` (if not already primary).
    /// - `APP_KEY` (if `SECRETS_ENCRYPTION_KEY` is primary).
    /// - `APP_PREVIOUS_KEYS` (each derived via HKDF-SHA256).
    pub fn from_config(config: &UserSecretsConfig, app: &App) -> Result<Self, SecretBoxError> {
        let explicit_key = config
            .encryption_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let app_key = app.key.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let better_auth_secret = config
            .better_auth_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (primary, used_app_key_as_primary, used_better_auth_as_primary) = if let Some(raw) =
            explicit_key
        {
            (decode_configured_key(raw)?, false, false)
        } else if let Some(app_key) = app_key {
            (derive_hkdf_key(app_key)?, true, false)
        } else if let Some(ba_secret) = better_auth_secret {
            (derive_hkdf_key(ba_secret)?, false, true)
        } else {
            return Err(SecretBoxError::Config(
                    "Set SECRETS_ENCRYPTION_KEY, APP_KEY, or BETTER_AUTH_SECRET to enable user secrets encryption".into(),
                ));
        };

        let mut previous: Vec<Zeroizing<[u8; KEY_BYTES]>> = Vec::new();
        let mut push_unique = |candidate: Zeroizing<[u8; KEY_BYTES]>| {
            if *candidate != *primary && !previous.iter().any(|existing| **existing == *candidate) {
                previous.push(candidate);
            }
        };

        for entry in config.previous_keys() {
            let parsed = if let Some(hkdf_secret) = entry.strip_prefix("hkdf:") {
                derive_hkdf_key(hkdf_secret)?
            } else {
                decode_configured_key(entry)?
            };
            push_unique(parsed);
        }

        if !used_better_auth_as_primary && let Some(ba_secret) = better_auth_secret {
            push_unique(derive_hkdf_key(ba_secret)?);
        }

        if !used_app_key_as_primary && let Some(app_key) = app_key {
            push_unique(derive_hkdf_key(app_key)?);
        }

        for prev_app_key in &app.previous_keys {
            let trimmed = prev_app_key.trim();
            if !trimmed.is_empty() {
                push_unique(derive_hkdf_key(trimmed)?);
            }
        }

        Ok(Self {
            primary: Arc::new(primary),
            previous: Arc::from(previous),
        })
    }

    /// Number of configured previous decryption keys for key rotation.
    #[must_use]
    pub fn previous_key_count(&self) -> usize {
        self.previous.len()
    }

    /// Encrypts `plaintext` into a `v1.<iv>.<tag>.<ciphertext>` base64url envelope using a fresh
    /// random 96-bit IV from the OS CSPRNG.
    pub fn encrypt(&self, plaintext: &str) -> Result<String, SecretBoxError> {
        if plaintext.is_empty() {
            return Err(SecretBoxError::Format(
                "secret plaintext must not be empty".into(),
            ));
        }

        let mut iv = [0_u8; IV_BYTES];
        getrandom::fill(&mut iv).map_err(|err| SecretBoxError::Random(err.to_string()))?;
        Ok(seal_with_iv(&self.primary, &iv, plaintext))
    }

    /// Decrypts a `v1.<iv>.<tag>.<ciphertext>` envelope, trying the primary key first and then
    /// each previous key.
    pub fn decrypt(&self, sealed: &str) -> Result<String, SecretBoxError> {
        self.decrypt_with_status(sealed)
            .map(DecryptedSecret::into_plaintext)
    }

    /// Decrypts a `v1.<iv>.<tag>.<ciphertext>` envelope and reports whether a previous key was
    /// used (signaling that the stored ciphertext should be re-encrypted with the primary key).
    pub fn decrypt_with_status(&self, sealed: &str) -> Result<DecryptedSecret, SecretBoxError> {
        let parsed = parse_envelope(sealed)?;

        if let Some(plaintext) = open_with_key(&self.primary, &parsed) {
            return Ok(DecryptedSecret {
                plaintext,
                needs_reencryption: false,
            });
        }

        for prev_key in self.previous.iter() {
            if let Some(plaintext) = open_with_key(prev_key, &parsed) {
                return Ok(DecryptedSecret {
                    plaintext,
                    needs_reencryption: true,
                });
            }
        }

        Err(SecretBoxError::Authentication)
    }
}

struct ParsedEnvelope {
    iv: [u8; IV_BYTES],
    tag: [u8; TAG_BYTES],
    ciphertext: Vec<u8>,
}

const ENCODED_IV_LEN: usize = 16;
const ENCODED_TAG_LEN: usize = 22;

fn parse_envelope(sealed: &str) -> Result<ParsedEnvelope, SecretBoxError> {
    let mut parts = sealed.split('.');
    let version = parts.next();
    let iv_part = parts.next();
    let tag_part = parts.next();
    let ciphertext_part = parts.next();
    let extra_part = parts.next();

    let (Some(SEALED_VERSION), Some(iv_b64), Some(tag_b64), Some(ct_b64), None) =
        (version, iv_part, tag_part, ciphertext_part, extra_part)
    else {
        return Err(SecretBoxError::Format(
            "expected v1.<iv>.<tag>.<ciphertext>".into(),
        ));
    };

    if iv_b64.is_empty() || tag_b64.is_empty() || ct_b64.is_empty() {
        return Err(SecretBoxError::Format(
            "envelope segments must not be empty".into(),
        ));
    }

    // Validate exact base64url lengths of fixed-size IV (12 B -> 16 chars) and tag (16 B -> 22 chars)
    // before allocating or decoding attacker-supplied segments.
    if iv_b64.len() != ENCODED_IV_LEN {
        return Err(SecretBoxError::Format(format!(
            "IV must be {IV_BYTES} bytes"
        )));
    }
    if tag_b64.len() != ENCODED_TAG_LEN {
        return Err(SecretBoxError::Format(format!(
            "auth tag must be {TAG_BYTES} bytes"
        )));
    }

    let iv_vec = URL_SAFE_NO_PAD
        .decode(iv_b64)
        .map_err(|_| SecretBoxError::Format("invalid base64url IV".into()))?;
    let tag_vec = URL_SAFE_NO_PAD
        .decode(tag_b64)
        .map_err(|_| SecretBoxError::Format("invalid base64url auth tag".into()))?;
    let ciphertext = URL_SAFE_NO_PAD
        .decode(ct_b64)
        .map_err(|_| SecretBoxError::Format("invalid base64url ciphertext".into()))?;

    let iv: [u8; IV_BYTES] = iv_vec
        .try_into()
        .map_err(|_| SecretBoxError::Format(format!("IV must be {IV_BYTES} bytes")))?;
    let tag: [u8; TAG_BYTES] = tag_vec
        .try_into()
        .map_err(|_| SecretBoxError::Format(format!("auth tag must be {TAG_BYTES} bytes")))?;

    Ok(ParsedEnvelope {
        iv,
        tag,
        ciphertext,
    })
}

pub(crate) fn seal_with_iv(key: &[u8; KEY_BYTES], iv: &[u8; IV_BYTES], plaintext: &str) -> String {
    let cipher = Aes256Gcm::new_from_slice(key).expect("AES-256 key is 32 bytes");
    let nonce = Nonce::<Aes256Gcm>::try_from(iv.as_slice()).expect("GCM nonce is 12 bytes");

    let mut buffer = plaintext.as_bytes().to_vec();
    let tag = cipher
        .encrypt_inout_detached(&nonce, b"", buffer.as_mut_slice().into())
        .expect("AES-256-GCM encrypts up to 64 GiB");

    format!(
        "{}.{}.{}.{}",
        SEALED_VERSION,
        URL_SAFE_NO_PAD.encode(iv),
        URL_SAFE_NO_PAD.encode(tag.as_slice()),
        URL_SAFE_NO_PAD.encode(&buffer),
    )
}

fn open_with_key(key: &[u8; KEY_BYTES], envelope: &ParsedEnvelope) -> Option<Zeroizing<String>> {
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    let nonce = Nonce::<Aes256Gcm>::try_from(envelope.iv.as_slice()).ok()?;
    let tag = Tag::<Aes256Gcm>::try_from(envelope.tag.as_slice()).ok()?;

    let mut buffer = Zeroizing::new(envelope.ciphertext.clone());
    cipher
        .decrypt_inout_detached(&nonce, b"", buffer.as_mut_slice().into(), &tag)
        .ok()?;

    let bytes = std::mem::take(&mut *buffer);
    match String::from_utf8(bytes) {
        Ok(s) => Some(Zeroizing::new(s)),
        Err(err) => {
            let _ = Zeroizing::new(err.into_bytes());
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exact cross-compatibility test vector generated with Node.js `node:crypto` using ZTS
    /// `packages/auth/src/user-secrets/secret-box.ts`:
    /// - `hkdfSync("sha256", secret, Buffer.alloc(0), "zts:user-secrets:v1", 32)`
    /// - `createCipheriv("aes-256-gcm", derived, iv)`
    /// - `v1.<iv>.<tag>.<ciphertext>` (base64url no-pad)
    #[test]
    fn matches_zts_node_hkdf_and_sealed_envelope_byte_for_byte() {
        let secret = "better-auth-test-secret-do-not-use-in-prod";
        let expected_derived_hex =
            "45404c509315d3b641c1b21712b9f3fe6a2b38a1ca8530cd7db0fdba3f912325";
        let iv: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
        let plain = "sk-proj-zts-cross-compat-test-1234";
        let node_sealed = "v1.AAECAwQFBgcICQoL._-r71AtyhHhPsQaLI-ea2g.z0RjE_3kDG6t7zb2pgF5VnG7NYTOL5W2d5FVJ0Phid1N3A";

        let derived = derive_hkdf_key(secret).expect("HKDF derivation");
        assert_eq!(hex::encode(*derived), expected_derived_hex);

        // Deterministic seal matches Node.js output byte-for-byte!
        let rust_sealed = seal_with_iv(&derived, &iv, plain);
        assert_eq!(rust_sealed, node_sealed);

        // SecretBox opens Node.js sealed envelope directly!
        let box_from_hkdf = SecretBox::from_hkdf_secret(secret).expect("secret box");
        assert_eq!(box_from_hkdf.decrypt(node_sealed).expect("decrypt"), plain);
    }

    #[test]
    fn matches_zts_raw_32_byte_key_vector() {
        let raw_key_hex = "0707070707070707070707070707070707070707070707070707070707070707";
        let iv: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
        let plain = "sk-test-secret";
        let node_sealed = "v1.AAECAwQFBgcICQoL.yfmnH5JxgZUT9stnzplZlw.a-rEBHh6rWQE14buhyw";

        let decoded = decode_configured_key(raw_key_hex).expect("hex decode");
        assert_eq!(*decoded, [7_u8; 32]);
        assert_eq!(seal_with_iv(&decoded, &iv, plain), node_sealed);

        let secret_box = SecretBox::new(*decoded);
        assert_eq!(secret_box.decrypt(node_sealed).expect("decrypt"), plain);
    }
}

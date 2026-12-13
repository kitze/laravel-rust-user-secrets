use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;
use laravel_rust_user_secrets::{
    AI_PROVIDER_KIND_PREFIX, SecretBox, SecretBoxError, UserSecretsConfig,
    UserSecretsServiceProvider, UserSecretsStore, ai_provider_kind, compute_last4,
    decode_configured_key, derive_hkdf_key,
};

const TEST_HEX_KEY_PRIMARY: &str =
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const TEST_HEX_KEY_OLD: &str = "a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0";

fn app_with_envs<const N: usize>(envs: [(&str, &str); N]) -> ApplicationBuilder {
    let mut all_envs = vec![
        ("DB_CONNECTION", "sqlite"),
        ("DATABASE_URL", "sqlite::memory:"),
    ];
    all_envs.extend(envs);

    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(all_envs)
        .with_providers(|providers| {
            providers.add(UserSecretsServiceProvider);
        })
        .refresh_database()
}

fn create_explicit_key_app() -> Application {
    app_with_envs([
        ("SECRETS_ENCRYPTION_KEY", TEST_HEX_KEY_PRIMARY),
        ("SECRETS_PREVIOUS_KEYS", TEST_HEX_KEY_OLD),
    ])
    .create()
}

fn create_app_key_fallback_app() -> Application {
    app_with_envs([(
        "APP_KEY",
        "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    )])
    .create()
}

fn create_zts_migration_app() -> Application {
    app_with_envs([
        ("SECRETS_ENCRYPTION_KEY", TEST_HEX_KEY_PRIMARY),
        (
            "BETTER_AUTH_SECRET",
            "better-auth-test-secret-do-not-use-in-prod",
        ),
        ("SECRETS_AUTO_ROTATE_ON_READ", "true"),
    ])
    .create()
}

#[test]
fn secret_box_roundtrip_tamper_wrong_key_and_key_formats() {
    let key = *decode_configured_key(TEST_HEX_KEY_PRIMARY).expect("valid hex key");
    let box1 = SecretBox::new(key);

    let s1 = box1.encrypt("sk-live-secret-9999").expect("encrypt 1");
    let s2 = box1.encrypt("sk-live-secret-9999").expect("encrypt 2");
    assert_ne!(s1, s2, "distinct random IV per encryption");
    assert!(s1.starts_with("v1."));
    assert_eq!(s1.split('.').count(), 4);
    assert_eq!(box1.decrypt(&s1).expect("decrypt"), "sk-live-secret-9999");

    // Tampered ciphertext fails authentication.
    let mut parts: Vec<String> = s1.split('.').map(ToOwned::to_owned).collect();
    let first = parts[3].chars().next().unwrap();
    let replacement = if first == 'A' { 'B' } else { 'A' };
    parts[3] = format!("{replacement}{}", &parts[3][1..]);
    let tampered = parts.join(".");
    assert!(matches!(
        box1.decrypt(&tampered),
        Err(SecretBoxError::Authentication)
    ));

    // Wrong key fails authentication.
    let wrong = SecretBox::new([9_u8; 32]);
    assert!(matches!(
        wrong.decrypt(&s1),
        Err(SecretBoxError::Authentication)
    ));

    // Malformed envelopes fail with Format error.
    for bad in [
        "",
        "v2.a.b.c",
        "v1.a.b",
        "v1.a.b.c.d",
        "v1..b.c",
        "v1.!!!.b.c",
    ] {
        assert!(
            matches!(box1.decrypt(bad), Err(SecretBoxError::Format(_))),
            "expected Format error for {bad:?}"
        );
    }

    // Laravel base64: prefix works too.
    let b64_key = decode_configured_key("base64:BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=")
        .expect("base64: key");
    assert_eq!(*b64_key, [7_u8; 32]);

    // Debug output redacts key material and plaintext.
    let dec = box1.decrypt_with_status(&s1).expect("status");
    assert!(!dec.needs_reencryption);
    assert!(!format!("{dec:?}").contains("sk-live-secret-9999"));
    assert!(!format!("{box1:?}").contains(TEST_HEX_KEY_PRIMARY));

    // UTF-8 safe last4 helper.
    assert_eq!(compute_last4("sk-12345678"), "5678");
    assert_eq!(compute_last4("ab"), "ab");
    assert_eq!(compute_last4("🔑αβγδ"), "αβγδ");
    assert_eq!(ai_provider_kind("openai"), "ai-provider:openai");
}

#[test]
fn config_debug_redacts_all_secrets() {
    let env = laravel::config::Env::from_iter([
        ("SECRETS_ENCRYPTION_KEY", TEST_HEX_KEY_PRIMARY),
        ("SECRETS_PREVIOUS_KEYS", TEST_HEX_KEY_OLD),
        ("BETTER_AUTH_SECRET", "super-secret-better-auth"),
    ]);
    let cfg = UserSecretsConfig::from_env(&env);
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains(TEST_HEX_KEY_PRIMARY));
    assert!(!dbg.contains(TEST_HEX_KEY_OLD));
    assert!(!dbg.contains("super-secret-better-auth"));
    assert!(dbg.contains("[REDACTED]"));
}

#[laravel::test(app = create_explicit_key_app)]
async fn store_upsert_get_list_summaries_prefix_isolation_and_delete(
    app: Application,
) -> laravel::Result<()> {
    let store = app.resolve::<UserSecretsStore>().await;

    // Upsert multiple secrets across two users and two namespaces.
    let summary = store
        .upsert("user_1", &ai_provider_kind("openai"), "sk-openai-test-1234")
        .await?;
    assert_eq!(summary.kind, "ai-provider:openai");
    assert_eq!(summary.last4, "1234");

    // Ensure JSON summary only exposes kind, last4, updatedAt (never plaintext/ciphertext).
    let json = serde_json::to_string(&summary)?;
    assert!(!json.contains("sk-openai"));
    assert!(!json.contains("ciphertext"));
    assert!(json.contains("\"last4\":\"1234\""));

    store
        .upsert("user_1", &ai_provider_kind("anthropic"), "sk-ant-test-9876")
        .await?;
    store
        .upsert("user_1", "webhook:stripe", "whsec_abcdef")
        .await?;
    store
        .upsert("user_2", &ai_provider_kind("openai"), "sk-other-user-0000")
        .await?;

    // Prefix filtering returns sorted summaries strictly scoped to user_1.
    let ai_summaries = store
        .list_summaries("user_1", Some(AI_PROVIDER_KIND_PREFIX))
        .await?;
    assert_eq!(ai_summaries.len(), 2);
    assert_eq!(ai_summaries[0].kind, "ai-provider:anthropic");
    assert_eq!(ai_summaries[0].last4, "9876");
    assert_eq!(ai_summaries[1].kind, "ai-provider:openai");
    assert_eq!(ai_summaries[1].last4, "1234");

    // Unfiltered list returns all 3 user_1 secrets only (never user_2).
    let all_u1 = store.list_summaries("user_1", None).await?;
    assert_eq!(all_u1.len(), 3);

    // Wildcard chars in kind_prefix do NOT act as SQL LIKE wildcards.
    assert!(store.list_summaries("user_1", Some("%")).await?.is_empty());
    assert!(
        store
            .list_summaries("user_1", Some("ai_provider:"))
            .await?
            .is_empty()
    );

    // Decrypt returns exact plaintext and enforces user isolation.
    assert_eq!(
        store.get("user_1", "ai-provider:openai").await?.as_deref(),
        Some("sk-openai-test-1234")
    );
    assert_eq!(
        store.get("user_2", "ai-provider:openai").await?.as_deref(),
        Some("sk-other-user-0000")
    );
    assert_eq!(store.get("user_2", "webhook:stripe").await?, None);

    // Upsert replaces existing row cleanly.
    let updated = store
        .upsert("user_1", "ai-provider:openai", "sk-openai-rotated-5555")
        .await?;
    assert_eq!(updated.last4, "5555");
    assert_eq!(
        store.get("user_1", "ai-provider:openai").await?.as_deref(),
        Some("sk-openai-rotated-5555")
    );

    // Delete is scoped by user_id and returns whether a row was removed.
    assert!(!store.delete("user_2", "webhook:stripe").await?);
    assert!(store.delete("user_1", "webhook:stripe").await?);
    assert!(!store.delete("user_1", "webhook:stripe").await?);
    assert_eq!(store.get("user_1", "webhook:stripe").await?, None);

    Ok(())
}

#[laravel::test(app = create_app_key_fallback_app)]
async fn falls_back_to_app_key_via_hkdf_when_secrets_key_unset(
    app: Application,
) -> laravel::Result<()> {
    let store = app.resolve::<UserSecretsStore>().await;
    store
        .upsert("user_42", "ai-provider:gemini", "AIza-test-key-7777")
        .await?;

    let decrypted = store.get("user_42", "ai-provider:gemini").await?;
    assert_eq!(decrypted.as_deref(), Some("AIza-test-key-7777"));

    // Confirm derivation matches derive_hkdf_key(APP_KEY).
    let expected_key =
        derive_hkdf_key("base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").expect("hkdf");
    let direct_box = SecretBox::new(*expected_key);
    let raw_ct: String = laravel::db::query!(
        "SELECT ciphertext FROM user_secrets WHERE user_id = 'user_42' AND kind = 'ai-provider:gemini'"
    )
    .scalar()
    .await?
    .expect("row");
    assert_eq!(
        direct_box.decrypt(&raw_ct).expect("decrypt"),
        "AIza-test-key-7777"
    );

    Ok(())
}

#[laravel::test(app = create_zts_migration_app)]
async fn decrypts_and_rotates_zts_node_sealed_rows_seamlessly(
    app: Application,
) -> laravel::Result<()> {
    let store = app.resolve::<UserSecretsStore>().await;
    let now = laravel::now().timestamp();

    // Insert a row literally encrypted by Node.js ZTS secret-box.ts using BETTER_AUTH_SECRET!
    let node_sealed =
        "v1.AAECAwQFBgcICQoL._-r71AtyhHhPsQaLI-ea2g.z0RjE_3kDG6t7zb2pgF5VnG7NYTOL5W2d5FVJ0Phid1N3A";
    laravel::db::query!(
        "INSERT INTO user_secrets (user_id, kind, ciphertext, last4, created_at, updated_at)
         VALUES ('migrated_user', 'ai-provider:openai', {node_sealed}, '1234', {now}, {now})"
    )
    .insert()
    .await?;

    // Also insert a second ZTS row for batch rotation testing.
    laravel::db::query!(
        "INSERT INTO user_secrets (user_id, kind, ciphertext, last4, created_at, updated_at)
         VALUES ('batch_user', 'ai-provider:openai', {node_sealed}, '1234', {now}, {now})"
    )
    .insert()
    .await?;

    // Reading migrated_user decrypts the Node.js envelope AND auto-rotates it to SECRETS_ENCRYPTION_KEY!
    let plaintext = store
        .get("migrated_user", "ai-provider:openai")
        .await?
        .expect("decrypted");
    assert_eq!(plaintext, "sk-proj-zts-cross-compat-test-1234");

    // Verify migrated_user's stored ciphertext is now sealed under primary SECRETS_ENCRYPTION_KEY.
    let updated_ct: String = laravel::db::query!(
        "SELECT ciphertext FROM user_secrets WHERE user_id = 'migrated_user' AND kind = 'ai-provider:openai'"
    )
    .scalar()
    .await?
    .expect("row");
    assert_ne!(updated_ct, node_sealed);
    let primary_only = SecretBox::new(*decode_configured_key(TEST_HEX_KEY_PRIMARY).expect("key"));
    assert_eq!(
        primary_only.decrypt(&updated_ct).expect("primary decrypt"),
        "sk-proj-zts-cross-compat-test-1234"
    );

    // Batch rotation rotates remaining batch_user row and skips already-current migrated_user row.
    let report = store.rotate_all().await?;
    assert_eq!(report.scanned, 2);
    assert_eq!(report.rotated, 1);
    assert_eq!(report.already_current, 1);

    // Second rotation pass is a clean no-op.
    let second = store.rotate_all().await?;
    assert_eq!(second.rotated, 0);
    assert_eq!(second.already_current, 2);

    Ok(())
}

#[laravel::test(app = create_explicit_key_app)]
async fn short_secrets_omit_last4_and_rotation_skips_undecryptable_rows(
    app: Application,
) -> laravel::Result<()> {
    let store = app.resolve::<UserSecretsStore>().await;
    let now = laravel::now().timestamp();

    // Short secrets (<=4 chars) must NOT leak full plaintext into `last4` summaries.
    let summary = store.upsert("user_pin", "pin:code", "7391").await?;
    assert_eq!(summary.last4, "");
    let listed = store.list_summaries("user_pin", None).await?;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].last4, "");
    assert_eq!(
        store.get("user_pin", "pin:code").await?.as_deref(),
        Some("7391")
    );

    // Oversized IV / tag segments fail Format validation cleanly without decoding.
    let oversized_iv = format!("v1.{}.{}.AAAA", "A".repeat(1024), "B".repeat(22));
    assert!(matches!(
        store.secret_box().decrypt(&oversized_iv),
        Err(SecretBoxError::Format(_))
    ));

    // Insert one undecryptable row (sealed with an unknown key) and one old-key row.
    let unknown_box = SecretBox::new([0xEE_u8; 32]);
    let corrupt_ct = unknown_box.encrypt("cannot-decrypt-me").unwrap();
    let old_box = SecretBox::new(*decode_configured_key(TEST_HEX_KEY_OLD).unwrap());
    let old_ct = old_box.encrypt("sk-legacy-rotate-9999").unwrap();

    laravel::db::query!(
        "INSERT INTO user_secrets (user_id, kind, ciphertext, last4, created_at, updated_at)
         VALUES ('bad_user', 'k1', {corrupt_ct}, 't-me', {now}, {now})"
    )
    .insert()
    .await?;
    laravel::db::query!(
        "INSERT INTO user_secrets (user_id, kind, ciphertext, last4, created_at, updated_at)
         VALUES ('old_user', 'k2', {old_ct}, '9999', {now}, {now})"
    )
    .insert()
    .await?;

    // rotate_all skips the undecryptable row and still rotates valid legacy rows cleanly.
    let report = store.rotate_all().await?;
    assert_eq!(report.scanned, 3);
    assert_eq!(report.rotated, 1);
    assert_eq!(report.already_current, 1);
    assert_eq!(report.failed, 1);
    assert_eq!(report.conflicted, 0);
    assert_eq!(
        report.scanned,
        report.rotated + report.already_current + report.failed + report.conflicted
    );
    assert_eq!(
        store.get("old_user", "k2").await?.as_deref(),
        Some("sk-legacy-rotate-9999")
    );

    Ok(())
}

#[laravel::test(app = create_explicit_key_app)]
async fn list_summaries_prefix_is_case_sensitive_and_rotation_covers_nonpositive_ids(
    app: Application,
) -> laravel::Result<()> {
    let store = app.resolve::<UserSecretsStore>().await;
    let now = laravel::now().timestamp();

    // Mixed-case kinds: prefix matching must be exact & case-sensitive across SQLite and Postgres.
    store
        .upsert("user_case", "ai-provider:openai", "sk-lower-1111")
        .await?;
    store
        .upsert("user_case", "AI-PROVIDER:openai", "sk-upper-2222")
        .await?;
    store
        .upsert("user_case", "Ai-Provider:mixed", "sk-mixed-3333")
        .await?;

    let lower = store
        .list_summaries("user_case", Some("ai-provider:"))
        .await?;
    assert_eq!(lower.len(), 1);
    assert_eq!(lower[0].kind, "ai-provider:openai");

    let upper = store
        .list_summaries("user_case", Some("AI-PROVIDER:"))
        .await?;
    assert_eq!(upper.len(), 1);
    assert_eq!(upper[0].kind, "AI-PROVIDER:openai");

    // Nonpositive IDs (-1, 0) plus positive ID (1000) sealed under old key must all rotate.
    let old_box = SecretBox::new(*decode_configured_key(TEST_HEX_KEY_OLD).unwrap());
    let ct_neg = old_box.encrypt("sk-neg-id-1111").unwrap();
    let ct_zero = old_box.encrypt("sk-zero-id-2222").unwrap();
    let ct_pos = old_box.encrypt("sk-pos-id-3333").unwrap();
    let ct_other_neg = old_box.encrypt("sk-other-neg-4444").unwrap();

    for (id, uid, kind, ct) in [
        (-1_i64, "u_ids", "k_neg", ct_neg),
        (0_i64, "u_ids", "k_zero", ct_zero),
        (1000_i64, "u_ids", "k_pos", ct_pos),
        (-5_i64, "u_other", "k_other", ct_other_neg),
    ] {
        laravel::db::query!(
            "INSERT INTO user_secrets (id, user_id, kind, ciphertext, last4, created_at, updated_at)
             VALUES ({id}, {uid}, {kind}, {ct}, '9999', {now}, {now})"
        )
        .insert()
        .await?;
    }

    let user_report = store.rotate_for_user("u_ids").await?;
    assert_eq!(user_report.scanned, 3);
    assert_eq!(user_report.rotated, 3);
    assert_eq!(user_report.already_current, 0);
    assert_eq!(user_report.failed, 0);
    assert_eq!(user_report.conflicted, 0);

    // rotate_all covers u_other's negative ID (-5) too, and sees u_ids's 3 rows as already_current.
    let all_report = store.rotate_all().await?;
    assert_eq!(all_report.rotated, 1);
    assert_eq!(all_report.failed, 0);
    assert_eq!(all_report.conflicted, 0);
    assert_eq!(
        all_report.scanned,
        all_report.rotated + all_report.already_current + all_report.failed + all_report.conflicted
    );

    // Verify primary-only decryption succeeds for all nonpositive-ID rows.
    let primary_only = SecretBox::new(*decode_configured_key(TEST_HEX_KEY_PRIMARY).unwrap());
    for (id, expected) in [
        (-1_i64, "sk-neg-id-1111"),
        (0_i64, "sk-zero-id-2222"),
        (1000_i64, "sk-pos-id-3333"),
        (-5_i64, "sk-other-neg-4444"),
    ] {
        let ct: String =
            laravel::db::query!("SELECT ciphertext FROM user_secrets WHERE id = {id}")
                .scalar()
                .await?
                .expect("row");
        assert_eq!(primary_only.decrypt(&ct).expect("primary decrypt"), expected);
    }

    Ok(())
}

#[laravel::test(app = create_explicit_key_app)]
async fn rotation_all_failed_batch_reports_exact_failure_count(
    app: Application,
) -> laravel::Result<()> {
    let store = app.resolve::<UserSecretsStore>().await;
    let now = laravel::now().timestamp();
    let unknown_box = SecretBox::new([0xDD_u8; 32]);
    let ct1 = unknown_box.encrypt("unreadable-secret-1").unwrap();
    let ct2 = unknown_box.encrypt("unreadable-secret-2").unwrap();

    for (kind, ct) in [("k1", ct1), ("k2", ct2)] {
        laravel::db::query!(
            "INSERT INTO user_secrets (user_id, kind, ciphertext, last4, created_at, updated_at)
             VALUES ('u_all_fail', {kind}, {ct}, 'et-1', {now}, {now})"
        )
        .insert()
        .await?;
    }

    let report = store.rotate_for_user("u_all_fail").await?;
    assert_eq!(report.scanned, 2);
    assert_eq!(report.rotated, 0);
    assert_eq!(report.already_current, 0);
    assert_eq!(report.failed, 2);
    assert_eq!(report.conflicted, 0);
    assert_eq!(
        report.scanned,
        report.rotated + report.already_current + report.failed + report.conflicted
    );

    Ok(())
}

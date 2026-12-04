use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("user_secrets", |table| {
            table.id();
            table.string("user_id").length(128).index();
            table.string("kind").length(128);
            table.text("ciphertext");
            table.string("last4").length(16);
            table.timestamps();

            table
                .unique(["user_id", "kind"])
                .name("user_secrets_user_id_kind_unique");
        })
        .await
}

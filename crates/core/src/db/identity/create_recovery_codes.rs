use crate::vo::identity::recovery_code::RecoveryCodeHash;
use crate::vo::identity::user_id::UserId;
use sqlx::PgExecutor;

pub(crate) async fn create_recovery_codes(
    ex: impl PgExecutor<'_>,
    user_id: UserId,
    code_hashes: &[RecoveryCodeHash],
) -> Result<(), anyhow::Error> {
    let code_hashes: Vec<Vec<u8>> = code_hashes
        .iter()
        .map(|hash| hash.as_bytes().to_vec())
        .collect();

    sqlx::query!(
        r#"
        INSERT INTO recovery_codes (user_id, code_hash)
        SELECT $1, code_hash
        FROM UNNEST($2::BYTEA[]) AS codes (code_hash)
        "#,
        user_id.as_uuid(),
        &code_hashes
    )
    .execute(ex)
    .await?;

    Ok(())
}

use crate::vo::identity::recovery_code::RecoveryCodeHash;
use crate::vo::identity::user_id::UserId;
use sqlx::PgExecutor;
use time::OffsetDateTime;

/// Returns `false` when the user has no active recovery code with this hash.
pub(crate) async fn use_recovery_code(
    ex: impl PgExecutor<'_>,
    user_id: UserId,
    code_hash: &RecoveryCodeHash,
    used_at: OffsetDateTime,
) -> Result<bool, anyhow::Error> {
    let result = sqlx::query!(
        r#"
        UPDATE recovery_codes
        SET used_at = $3
        WHERE user_id = $1
          AND code_hash = $2
          AND used_at IS NULL
          AND revoked_at IS NULL
        "#,
        user_id.as_uuid(),
        code_hash.as_bytes(),
        used_at
    )
    .execute(ex)
    .await?;

    Ok(result.rows_affected() == 1)
}

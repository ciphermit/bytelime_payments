use crate::vo::identity::user_id::UserId;
use sqlx::PgExecutor;
use time::OffsetDateTime;

pub(crate) async fn revoke_user_sessions(
    ex: impl PgExecutor<'_>,
    user_id: UserId,
    revoked_at: OffsetDateTime,
) -> Result<(), anyhow::Error> {
    sqlx::query!(
        r#"
        UPDATE user_sessions
        SET revoked_at = $2
        WHERE user_id = $1
          AND revoked_at IS NULL
          AND expires_at > $2
        "#,
        user_id.as_uuid(),
        revoked_at
    )
    .execute(ex)
    .await?;

    Ok(())
}

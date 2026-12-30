use crate::vo::identity::user_id::UserId;
use crate::vo::session::session_id::SessionId;
use sqlx::PgExecutor;

pub(crate) async fn count_mfa_disable_failures(
    ex: impl PgExecutor<'_>,
    user_id: UserId,
    session_id: SessionId,
) -> Result<i64, anyhow::Error> {
    let count = sqlx::query_scalar!(
        r#"
        SELECT COUNT(*) AS "count!"
        FROM auth_security_events
        WHERE user_id = $1
          AND event_type = 'mfa_disable_failed'
          AND metadata ->> 'session_id' = $2
        "#,
        user_id.as_uuid(),
        session_id.as_uuid().to_string()
    )
    .fetch_one(ex)
    .await?;

    Ok(count)
}

use crate::entities::session::session::Session;
use sqlx::PgExecutor;

pub(crate) async fn update_session(
    ex: impl PgExecutor<'_>,
    session: &Session,
) -> Result<(), anyhow::Error> {
    sqlx::query!(
        "UPDATE user_sessions SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL",
        session.id().as_uuid(),
        session.revoked_at()
    )
    .execute(ex)
    .await?;

    Ok(())
}

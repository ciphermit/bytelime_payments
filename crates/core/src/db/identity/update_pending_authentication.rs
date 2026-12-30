use crate::entities::session::pending_authentication::PendingAuthentication;
use sqlx::PgExecutor;

pub(crate) async fn update_pending_authentication(
    ex: impl PgExecutor<'_>,
    pending_authentication: &PendingAuthentication,
) -> Result<(), anyhow::Error> {
    sqlx::query!(
        r#"
        UPDATE pending_authentications
        SET attempts = $2, consumed_at = $3, revoked_at = $4
        WHERE id = $1
    "#,
        pending_authentication.id().as_uuid(),
        i16::from(pending_authentication.attempts()),
        pending_authentication.consumed_at(),
        pending_authentication.revoked_at()
    )
    .execute(ex)
    .await?;

    Ok(())
}

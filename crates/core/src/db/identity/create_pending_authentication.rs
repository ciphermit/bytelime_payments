use crate::entities::session::pending_authentication::PendingAuthentication;
use sqlx::PgExecutor;

pub async fn create_pending_authentication(
    ex: impl PgExecutor<'_>,
    pending_authentication: PendingAuthentication,
) -> Result<(), sqlx::Error> {
    sqlx::query!(r#""#);

    Ok(())
}

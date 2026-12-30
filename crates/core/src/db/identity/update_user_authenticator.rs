use crate::entities::identity::user_authenticator::UserAuthenticator;
use sqlx::PgExecutor;

pub async fn update_user_authenticator(
    ex: impl PgExecutor<'_>,
    authenticator: &UserAuthenticator,
) -> Result<(), anyhow::Error> {
    sqlx::query!(
        r#"UPDATE user_authenticators SET confirmed_at = $2, revoked_at = $3 WHERE id = $1"#,
        authenticator.id().as_uuid(),
        authenticator.confirmed_at(),
        authenticator.revoked_at()
    )
    .execute(ex)
    .await?;

    Ok(())
}

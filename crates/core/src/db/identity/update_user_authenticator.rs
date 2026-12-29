use crate::entities::identity::user_authenticator::UserAuthenticator;
use sqlx::PgExecutor;

pub async fn update_user_authenticator(
    ex: impl PgExecutor<'_>,
    authenticator: &UserAuthenticator,
) -> Result<(), anyhow::Error> {
    sqlx::query!(
        r#"UPDATE user_authenticators SET confirmed_at = $1 WHERE id = $2"#,
        authenticator.confirmed_at(),
        authenticator.id().as_uuid()
    )
    .execute(ex)
    .await?;

    Ok(())
}

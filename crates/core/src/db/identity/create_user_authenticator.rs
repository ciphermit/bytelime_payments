use crate::entities::identity::user_authenticator::UserAuthenticator;
use sqlx::PgExecutor;

pub async fn create_user_authenticator(
    ex: impl PgExecutor<'_>,
    authenticator: &UserAuthenticator,
) -> Result<(), anyhow::Error> {
    sqlx::query!(
        r#"
            INSERT INTO user_authenticators
                (id, user_id, kind)
            VALUES ($1, $2, $3);
        "#,
        authenticator.id().as_uuid(),
        authenticator.user_id().as_uuid(),
        authenticator.kind().as_str()
    ).execute(ex).await?;

    Ok(())
}

use crate::vo::identity::authenticator_id::AuthenticatorId;
use sqlx::PgExecutor;
use time::OffsetDateTime;

pub async fn confirm_user_authenticator(
    ex: impl PgExecutor<'_>,
    authenticator_id: &AuthenticatorId,
    confirmed_at: Option<OffsetDateTime>,
) -> Result<(), anyhow::Error> {
    sqlx::query!(
        r#"UPDATE user_authenticators SET confirmed_at = $1 WHERE id = $2"#,
        confirmed_at,
        authenticator_id.as_uuid()
    )
    .execute(ex)
    .await?;

    Ok(())
}

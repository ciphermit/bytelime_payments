use crate::vo::identity::authenticator_id::AuthenticatorId;
use sqlx::PgExecutor;

pub async fn update_totp_last_accepted_counter(
    ex: impl PgExecutor<'_>,
    authenticator_id: &AuthenticatorId,
    last_accepted_counter: i64,
) -> Result<(), anyhow::Error> {
    sqlx::query!(
        r#"UPDATE totp_credentials SET last_accepted_counter = $1 WHERE authenticator_id = $2 "#,
        last_accepted_counter,
        authenticator_id.as_uuid()
    )
    .execute(ex)
    .await?;

    Ok(())
}

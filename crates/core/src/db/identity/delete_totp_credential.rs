use crate::vo::identity::authenticator_id::AuthenticatorId;
use sqlx::PgExecutor;

pub(crate) async fn delete_totp_credential(
    ex: impl PgExecutor<'_>,
    authenticator_id: &AuthenticatorId,
) -> Result<(), anyhow::Error> {
    sqlx::query!(
        r#"DELETE FROM totp_credentials WHERE authenticator_id = $1"#,
        authenticator_id.as_uuid()
    )
    .execute(ex)
    .await?;

    Ok(())
}

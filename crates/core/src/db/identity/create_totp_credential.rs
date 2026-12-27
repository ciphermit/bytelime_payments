use crate::security::secret_cipher::EncryptedSecret;
use crate::vo::identity::authenticator_id::AuthenticatorId;
use crate::vo::identity::totp_algorithm::TotpAlgorithm;
use sqlx::PgExecutor;

pub async fn create_totp_credential(
    ex: impl PgExecutor<'_>,
    authenticator_id: &AuthenticatorId,
    secret_encrypted: &EncryptedSecret,
    totp_algorithm: TotpAlgorithm,
    digits: u8,
    period_seconds: u8,
) -> Result<(), anyhow::Error> {
    sqlx::query!(
        r#"
        INSERT INTO totp_credentials (
            authenticator_id,
            secret_encrypted,
            encryption_key_version,
            algorithm,
            digits,
            period_seconds
        ) VALUES ($1, $2, $3, $4, $5, $6);
"#,
        authenticator_id.as_uuid(),
        secret_encrypted.bytes,
        secret_encrypted.key_version.as_i16(),
        totp_algorithm.as_str(),
        i16::from(digits),
        i16::from(period_seconds)
    )
    .execute(ex)
    .await?;

    Ok(())
}

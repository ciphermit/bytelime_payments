use crate::entities::identity::user_authenticator::{UserAuthenticator, UserAuthenticatorSnapshot};
use crate::security::secret_cipher::EncryptedSecret;
use crate::vo::identity::authenticator_id::AuthenticatorId;
use crate::vo::identity::mfa_method::MfaMethod;
use crate::vo::identity::totp_encryption_key_version::TotpEncryptionKeyVersion;
use crate::vo::identity::user_id::UserId;
use sqlx::PgExecutor;
use time::OffsetDateTime;
use uuid::Uuid;

pub(crate) struct ConfirmedTotp {
    pub authenticator: UserAuthenticator,
    pub secret: EncryptedSecret,
    pub last_accepted_counter: Option<i64>,
}

struct Row {
    id: Uuid,
    user_id: Uuid,
    kind: String,
    confirmed_at: Option<OffsetDateTime>,
    revoked_at: Option<OffsetDateTime>,
    secret_encrypted: Vec<u8>,
    encryption_key_version: i16,
    last_accepted_counter: Option<i64>,
}

pub(crate) async fn find_confirmed_totp(
    ex: impl PgExecutor<'_>,
    user_id: UserId,
) -> Result<Option<ConfirmedTotp>, anyhow::Error> {
    let row = sqlx::query_as!(
        Row,
        r#"
        SELECT
            ua.id,
            ua.user_id,
            ua.kind,
            ua.confirmed_at,
            ua.revoked_at,
            tc.secret_encrypted,
            tc.encryption_key_version,
            tc.last_accepted_counter
        FROM user_authenticators ua
        JOIN totp_credentials tc ON tc.authenticator_id = ua.id
        WHERE
            ua.user_id = $1 AND
            ua.kind = $2 AND
            ua.revoked_at IS NULL AND
            ua.confirmed_at IS NOT NULL
    "#,
        user_id.as_uuid(),
        MfaMethod::Totp.as_str()
    )
    .fetch_optional(ex)
    .await?;

    row.map(ConfirmedTotp::try_from).transpose()
}

impl TryFrom<Row> for ConfirmedTotp {
    type Error = anyhow::Error;

    fn try_from(row: Row) -> Result<Self, Self::Error> {
        Ok(Self {
            authenticator: UserAuthenticator::restore(&UserAuthenticatorSnapshot {
                id: AuthenticatorId::from(row.id),
                user_id: UserId::from(row.user_id),
                kind: row.kind.parse()?,
                confirmed_at: row.confirmed_at,
                revoked_at: row.revoked_at,
            }),
            secret: EncryptedSecret {
                bytes: row.secret_encrypted,
                key_version: TotpEncryptionKeyVersion::try_from(row.encryption_key_version)?,
            },
            last_accepted_counter: row.last_accepted_counter,
        })
    }
}

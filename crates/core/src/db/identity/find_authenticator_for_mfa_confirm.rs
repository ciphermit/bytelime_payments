use crate::entities::identity::user_authenticator::{UserAuthenticator, UserAuthenticatorSnapshot};
use crate::security::secret_cipher::EncryptedSecret;
use crate::vo::identity::authenticator_id::AuthenticatorId;
use crate::vo::identity::mfa_method::MfaMethod;
use crate::vo::identity::totp_encryption_key_version::TotpEncryptionKeyVersion;
use crate::vo::identity::user_id::UserId;
use sqlx::PgExecutor;
use time::OffsetDateTime;
use uuid::Uuid;

pub(crate) struct UnconfirmedTotp {
    pub authenticator: UserAuthenticator,
    pub secret: EncryptedSecret,
}

struct Row {
    id: Uuid,
    user_id: Uuid,
    kind: String,
    confirmed_at: Option<OffsetDateTime>,
    revoked_at: Option<OffsetDateTime>,
    secret_encrypted: Vec<u8>,
    encryption_key_version: i16,
}

pub(crate) async fn find_unconfirmed_totp(
    ex: impl PgExecutor<'_>,
    authenticator_id: AuthenticatorId,
    user_id: UserId,
    creation_deadline: OffsetDateTime,
) -> Result<Option<UnconfirmedTotp>, anyhow::Error> {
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
            tc.encryption_key_version
        FROM user_authenticators ua
        JOIN totp_credentials tc ON tc.authenticator_id = ua.id
        WHERE
            ua.id = $1 AND
            ua.user_id = $2 AND
            ua.kind = $4 AND
            ua.revoked_at IS NULL AND
            ua.confirmed_at IS NULL AND
            ua.created_at >= $3
    "#,
        authenticator_id.as_uuid(),
        user_id.as_uuid(),
        creation_deadline,
        MfaMethod::Totp.as_str()
    )
    .fetch_optional(ex)
    .await?;

    row.map(UnconfirmedTotp::try_from).transpose()
}

impl TryFrom<Row> for UnconfirmedTotp {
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
        })
    }
}

use crate::entities::identity::user_authenticator::{UserAuthenticator, UserAuthenticatorSnapshot};
use crate::vo::identity::authenticator_id::AuthenticatorId;
use crate::vo::identity::mfa_method::MfaMethod;
use crate::vo::identity::user_id::UserId;
use sqlx::PgExecutor;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

struct Row {
    id: Uuid,
    user_id: Uuid,
    kind: String,
    last_used_at: Option<OffsetDateTime>,
    confirmed_at: Option<OffsetDateTime>,
    revoked_at: Option<OffsetDateTime>,
}

pub async fn find_authenticator_for_mfa_confirm(
    ex: impl PgExecutor<'_>,
    authenticator_id: AuthenticatorId,
    user_id: UserId,
    kind: MfaMethod,
    creation_deadline: OffsetDateTime,
) -> Result<(), anyhow::Error> {
    sqlx::query_as!(
        Row,
        r#"
        SELECT
            id,
            user_id,
            kind,
            last_used_at,
            confirmed_at,
            revoked_at
        FROM user_authenticators
        WHERE
            id = $1 AND
            kind = $2 AND
            user_id = $3 AND
            revoked_at IS NULL AND
            confirmed_at IS NULL AND
            created_at >= $4
            ;
    "#,
        authenticator_id.as_uuid(),
        kind.as_str(),
        user_id.as_uuid(),
        creation_deadline
    )
    .fetch_optional(ex)
    .await?;

    Ok(())
}

impl TryFrom<Row> for UserAuthenticator {
    type Error = anyhow::Error;

    fn try_from(row: Row) -> Result<Self, Self::Error> {
        Ok(UserAuthenticator::restore(&UserAuthenticatorSnapshot {
            id: AuthenticatorId::from(row.id),
            user_id: UserId::from(row.user_id),
            revoked_at: row.revoked_at,
            confirmed_at: row.confirmed_at,
            kind: row.kind.parse()?,
        }))
    }
}

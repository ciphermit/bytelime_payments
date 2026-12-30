use crate::entities::session::pending_authentication::{
    PendingAuthentication, PendingAuthenticationSnapshot,
};
use crate::security::secure_token::HASH_LEN;
use crate::vo::identity::mfa_method::MfaMethod;
use crate::vo::identity::user_agent::UserAgent;
use crate::vo::identity::user_id::UserId;
use crate::vo::session::pending_authentication_id::PendingAuthenticationId;
use crate::vo::session::pending_authentication_token::PendingAuthenticationTokenHash;
use sqlx::PgExecutor;
use sqlx::types::ipnetwork::IpNetwork;
use time::OffsetDateTime;
use uuid::Uuid;

struct Row {
    id: Uuid,
    user_id: Uuid,
    token_hash: Vec<u8>,
    primary_auth_method: String,
    allowed_mfa_methods: Vec<String>,
    attempts: i16,
    ip_address: IpNetwork,
    user_agent: String,
    expires_at: OffsetDateTime,
    consumed_at: Option<OffsetDateTime>,
    revoked_at: Option<OffsetDateTime>,
}

pub(crate) async fn find_pending_auth_by_token_hash(
    ex: impl PgExecutor<'_>,
    token_hash: &PendingAuthenticationTokenHash,
) -> Result<Option<PendingAuthentication>, anyhow::Error> {
    let row = sqlx::query_as!(
        Row,
        r#"
            SELECT
                id, user_id, token_hash, primary_auth_method, allowed_mfa_methods,
                attempts, ip_address, user_agent, expires_at, consumed_at, revoked_at
            FROM pending_authentications
            WHERE token_hash = $1
            FOR UPDATE
        "#,
        token_hash.as_bytes()
    )
    .fetch_optional(ex)
    .await?;

    row.map(PendingAuthentication::try_from).transpose()
}

impl TryFrom<Row> for PendingAuthentication {
    type Error = anyhow::Error;

    fn try_from(row: Row) -> Result<Self, Self::Error> {
        let token: [u8; HASH_LEN] = row.token_hash.as_slice().try_into()?;
        let allowed_mfa_methods = row
            .allowed_mfa_methods
            .iter()
            .map(|method| method.parse())
            .collect::<Result<Vec<MfaMethod>, _>>()?;

        Ok(PendingAuthentication::restore(
            PendingAuthenticationSnapshot {
                id: PendingAuthenticationId::from(row.id),
                user_id: UserId::from(row.user_id),
                expires_at: row.expires_at,
                consumed_at: row.consumed_at,
                revoked_at: row.revoked_at,
                user_agent: UserAgent::new(Some(row.user_agent.as_str())),
                primary_auth_method: row.primary_auth_method.parse()?,
                attempts: u8::try_from(row.attempts)?,
                token_hash: PendingAuthenticationTokenHash::from_bytes(token),
                ip_address: row.ip_address.ip(),
                allowed_mfa_methods,
            },
        ))
    }
}

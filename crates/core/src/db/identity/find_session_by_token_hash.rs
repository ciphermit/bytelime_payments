use crate::entities::session::session::{CompletedMfa, Session, SessionSnapshot};
use crate::security::secure_token::HASH_LEN;
use crate::vo::identity::user_agent::UserAgent;
use crate::vo::identity::user_id::UserId;
use crate::vo::session::session_id::SessionId;
use crate::vo::session::session_token::SessionTokenHash;
use sqlx::PgExecutor;
use sqlx::types::ipnetwork::IpNetwork;
use time::OffsetDateTime;
use uuid::Uuid;

struct Row {
    id: Uuid,
    user_id: Uuid,
    ip_address: IpNetwork,
    user_agent: String,
    expires_at: OffsetDateTime,
    authenticated_at: OffsetDateTime,
    primary_auth_method: String,
    mfa_method: Option<String>,
    mfa_verified_at: Option<OffsetDateTime>,
    revoked_at: Option<OffsetDateTime>,
    token_hash: Vec<u8>,
}

pub(crate) async fn find_session_by_token_hash(
    ex: impl PgExecutor<'_>,
    token_hash: &SessionTokenHash,
) -> Result<Option<Session>, anyhow::Error> {
    let row = sqlx::query_as!(
        Row,
        r#"
            SELECT
                id, user_id, token_hash, ip_address, user_agent,
                expires_at, authenticated_at, primary_auth_method,
                mfa_method, mfa_verified_at, revoked_at
            FROM user_sessions
            WHERE token_hash = $1
            FOR UPDATE
        "#,
        token_hash.as_bytes()
    )
    .fetch_optional(ex)
    .await?;

    row.map(Session::try_from).transpose()
}

impl TryFrom<Row> for Session {
    type Error = anyhow::Error;

    fn try_from(row: Row) -> Result<Self, Self::Error> {
        let token: [u8; HASH_LEN] = row.token_hash.as_slice().try_into()?;
        let mfa = match (row.mfa_method, row.mfa_verified_at) {
            (Some(method), Some(verified_at)) => {
                Some(CompletedMfa::new(method.parse()?, verified_at))
            }
            (None, None) => None,
            _other => anyhow::bail!("Inconsistent MFA state for session {}", row.id),
        };

        Ok(Session::restore(SessionSnapshot {
            id: SessionId::from(row.id),
            user_id: UserId::from(row.user_id),
            expires_at: row.expires_at,
            authenticated_at: row.authenticated_at,
            primary_auth_method: row.primary_auth_method.parse()?,
            revoked_at: row.revoked_at,
            ip_address: row.ip_address.ip(),
            token_hash: SessionTokenHash::from_bytes(token),
            user_agent: UserAgent::new(Some(row.user_agent.as_str())),
            mfa,
        }))
    }
}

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

pub(super) struct SessionRow {
    pub(super) id: Uuid,
    pub(super) user_id: Uuid,
    pub(super) ip_address: IpNetwork,
    pub(super) user_agent: String,
    pub(super) expires_at: OffsetDateTime,
    pub(super) authenticated_at: OffsetDateTime,
    pub(super) primary_auth_method: String,
    pub(super) mfa_method: Option<String>,
    pub(super) mfa_verified_at: Option<OffsetDateTime>,
    pub(super) revoked_at: Option<OffsetDateTime>,
    pub(super) token_hash: Vec<u8>,
}

pub(crate) async fn find_session_by_token_hash(
    ex: impl PgExecutor<'_>,
    token_hash: &SessionTokenHash,
) -> Result<Option<Session>, anyhow::Error> {
    let row = sqlx::query_as!(
        SessionRow,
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

impl TryFrom<SessionRow> for Session {
    type Error = anyhow::Error;

    fn try_from(row: SessionRow) -> Result<Self, Self::Error> {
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

use crate::vo::identity::auth_method::AuthMethod;
use crate::vo::identity::user_id::UserId;
use crate::vo::session::session_id::SessionId;
use sqlx::PgExecutor;
use time::OffsetDateTime;

pub(crate) struct ActiveSession {
    pub primary_auth_method: AuthMethod,
    pub authenticated_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

struct Row {
    primary_auth_method: String,
    authenticated_at: OffsetDateTime,
    expires_at: OffsetDateTime,
}

pub(crate) async fn find_active_session(
    ex: impl PgExecutor<'_>,
    session_id: SessionId,
    user_id: UserId,
) -> Result<Option<ActiveSession>, anyhow::Error> {
    let row = sqlx::query_as!(
        Row,
        r#"
        SELECT primary_auth_method, authenticated_at, expires_at
        FROM user_sessions
        WHERE id = $1
          AND user_id = $2
          AND revoked_at IS NULL
          AND expires_at > NOW()
        FOR UPDATE
        "#,
        session_id.as_uuid(),
        user_id.as_uuid()
    )
    .fetch_optional(ex)
    .await?;

    row.map(ActiveSession::try_from).transpose()
}

impl TryFrom<Row> for ActiveSession {
    type Error = anyhow::Error;

    fn try_from(row: Row) -> Result<Self, Self::Error> {
        Ok(Self {
            primary_auth_method: row.primary_auth_method.parse()?,
            authenticated_at: row.authenticated_at,
            expires_at: row.expires_at,
        })
    }
}

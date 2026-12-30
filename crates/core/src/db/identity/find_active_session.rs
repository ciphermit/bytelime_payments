use crate::db::identity::find_session_by_token_hash::SessionRow;
use crate::entities::session::session::Session;
use crate::vo::identity::user_id::UserId;
use crate::vo::session::session_id::SessionId;
use sqlx::PgExecutor;

pub(crate) async fn find_active_session(
    ex: impl PgExecutor<'_>,
    session_id: SessionId,
    user_id: UserId,
) -> Result<Option<Session>, anyhow::Error> {
    let row = sqlx::query_as!(
        SessionRow,
        r#"
        SELECT
            id, user_id, token_hash, ip_address, user_agent,
            expires_at, authenticated_at, primary_auth_method,
            mfa_method, mfa_verified_at, revoked_at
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

    row.map(Session::try_from).transpose()
}

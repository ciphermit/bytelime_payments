use crate::vo::session::session_token::SessionTokenHash;
use sqlx::PgExecutor;

struct Row {
    id: String,
    status: String,
    display_name: String,
}

pub async fn find_user_by_session_token_hash(
    ex: impl PgExecutor<'_>,
    session_token_hash: &SessionTokenHash,
) -> Result<(), anyhow::Error> {
    sqlx::query_as!(
        Row,
        "SELECT id, status, display_name FROM users WHERE token_hash = $1"
    )
    .Ok(())
}

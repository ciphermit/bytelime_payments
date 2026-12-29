use crate::vo::identity::user_id::UserId;
use sqlx::PgExecutor;

pub async fn lock_user(ex: impl PgExecutor<'_>, user_id: UserId) -> Result<(), anyhow::Error> {
    sqlx::query!(
        r#"SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE"#,
        user_id.as_uuid()
    )
    .fetch_optional(ex)
    .await?;

    Ok(())
}

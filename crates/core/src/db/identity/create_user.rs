use crate::vo::identity::user_id::UserId;
use crate::vo::identity::user_status::UserStatus;
use crate::vo::identity::{display_name::DisplayName, email::Email, password_hash::PasswordHash};
use anyhow::Context;
use sqlx::PgExecutor;
use sqlx::postgres::PgQueryResult;

pub(crate) async fn create_user(
    ex: impl PgExecutor<'_>,
    user_id: UserId,
    email: &Email,
    display_name: &DisplayName,
    password_hash: &PasswordHash,
) -> Result<PgQueryResult, anyhow::Error> {
    sqlx::query!(
        r#"
            WITH new_user AS (
                INSERT INTO users (id, display_name, status)
                VALUES ($1, $2, $3)
                RETURNING id AS user_id
            ),
            user_email AS (
                INSERT INTO user_emails (user_id, email, normalized_email, is_primary)
                SELECT user_id, $4, $5, $6
                FROM new_user RETURNING user_id
            )   
            INSERT INTO password_credentials (user_id, password_hash)
            SELECT user_id, $7
            FROM new_user
            ;
        "#,
        user_id.as_uuid(),
        display_name.as_str(),
        UserStatus::default().as_str(),
        email.value(),
        email.normalized_value(),
        false,
        password_hash.expose_secret()
    )
    .execute(ex)
    .await
    .context("failed to create user")
}

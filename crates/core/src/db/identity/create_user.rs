use sqlx::PgExecutor;
use sqlx::postgres::PgQueryResult;
use crate::vo::identity::{display_name::DisplayName, email::Email, password_hash::PasswordHash};
use crate::vo::identity::user_status::UserStatus;

pub async fn create_user(
    ex: impl PgExecutor<'_>,
    email: Email,
    display_name: DisplayName,
    password_hash: PasswordHash,
) -> Result<PgQueryResult, sqlx::Error> {
    sqlx::query!(
        r#"
            WITH new_user AS (
                INSERT INTO users (display_name, status)
                VALUES ($1, $2)
                RETURNING id AS user_id
            ),
            user_email AS (
                INSERT INTO user_emails (user_id, email, normalized_email, is_primary)
                SELECT user_id, $3, $4, $5
                FROM new_user RETURNING user_id
            )
            INSERT INTO password_credentials (user_id, password_hash)
            SELECT user_id, $6
            FROM new_user
            ;
        "#,
        display_name.as_str(),
        UserStatus::default().as_str(),
        email.value(),
        email.normalized_value(),
        false,
        password_hash.expose_secret()
    ).execute(ex).await
}

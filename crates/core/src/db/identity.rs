use sqlx::PgExecutor;
use sqlx::postgres::PgQueryResult;

use crate::entities::identity::user::UserStatus;
use crate::vo::identity::{display_name::DisplayName, email::Email, password_hash::PasswordHash};

pub async fn email_exists(ex: impl PgExecutor<'_>, email: &Email) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar!(
        r#"SELECT EXISTS (
               SELECT 1 FROM user_emails WHERE normalized_email = $1
           ) AS "exists!""#,
        email.normalized_value()
    )
    .fetch_one(ex)
    .await
}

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

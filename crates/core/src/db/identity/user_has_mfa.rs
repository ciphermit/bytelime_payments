use sqlx::PgExecutor;
use crate::vo::identity::user_id::UserId;

pub async fn user_has_mfa(ex: impl PgExecutor<'_>, user_id: &UserId) -> Result<bool, sqlx::Error>{
    sqlx::query_scalar!(
        r#"
            SELECT EXISTS (
                SELECT
                    1
                FROM
                    user_authenticators
                WHERE
                    user_id = $1
                AND revoked_at IS NULL
                AND confirmed_at IS NOT NULL
            ) as "exists!";
        "#,
        user_id.as_uuid()
    ).fetch_one(ex).await
}
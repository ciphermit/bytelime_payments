use anyhow::Context;
use sqlx::PgExecutor;
use crate::vo::identity::{ email::Email};

pub(crate) async fn email_exists(ex: impl PgExecutor<'_>, email: &Email) -> Result<bool, anyhow::Error> {
    sqlx::query_scalar!(
        r#"SELECT EXISTS (
               SELECT 1 FROM user_emails WHERE normalized_email = $1
           ) AS "exists!""#,
        email.normalized_value()
    )
        .fetch_one(ex)
        .await.context("failed to check email existence")
}
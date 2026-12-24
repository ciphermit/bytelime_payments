use crate::vo::identity::mfa_method::MfaMethod;
use crate::vo::identity::user_id::UserId;
use sqlx::PgExecutor;

struct Row {
    kind: String,
}

pub async fn find_active_user_authenticators(
    ex: impl PgExecutor<'_>,
    user_id: &UserId,
) -> Result<Vec<MfaMethod>, anyhow::Error> {
    let kinds = sqlx::query_scalar!(
    r#"
        SELECT DISTINCT kind
        FROM user_authenticators
        WHERE user_id = $1
          AND confirmed_at IS NOT NULL
          AND revoked_at IS NULL
    "#,
    user_id.as_uuid()
)
        .fetch_all(ex)
        .await?;

    kinds
        .into_iter()
        .map(|kind| kind.parse::<MfaMethod>())
        .collect()
}

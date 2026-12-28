use crate::vo::identity::mfa_method::MfaMethod;
use crate::vo::identity::user_id::UserId;
use sqlx::PgExecutor;

pub async fn delete_unconfirmed_user_authenticators(
    ex: impl PgExecutor<'_>,
    user_id: UserId,
    kind: MfaMethod,
) -> Result<(), anyhow::Error> {
    sqlx::query!(
        r#"
        DELETE FROM user_authenticators
        WHERE user_id = $1
          AND kind = $2
          AND confirmed_at IS NULL
          AND revoked_at IS NULL
        "#,
        user_id.as_uuid(),
        kind.as_str()
    )
    .execute(ex)
    .await?;

    Ok(())
}

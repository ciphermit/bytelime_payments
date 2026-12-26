use anyhow::Context;
use crate::entities::session::pending_authentication::PendingAuthentication;
use sqlx::PgExecutor;
use sqlx::types::ipnetwork::IpNetwork;

pub(crate) async fn create_pending_authentication(
    ex: impl PgExecutor<'_>,
    pending_authentication: &PendingAuthentication,
) -> Result<(), anyhow::Error> {
    sqlx::query!(
        r#"
        INSERT INTO pending_authentications (
            id,
            user_id,
            token_hash,
            primary_auth_method,
            allowed_mfa_methods,
            ip_address,
            user_agent,
            expires_at
         ) VALUES (
            $1,
            $2,
            $3,
            $4,
            $5,
            $6,
            $7,
            $8
         );
    "#,
        pending_authentication.id().as_uuid(),
        pending_authentication.user_id().as_uuid(),
        pending_authentication.token_hash().as_bytes(),
        pending_authentication.primary_auth_method().as_str(),
        &pending_authentication
            .allowed_mfa_methods()
            .iter()
            .map(|v| v.as_str().to_string())
            .collect::<Vec<String>>(),
        IpNetwork::from(pending_authentication.ip_address()),
        pending_authentication.user_agent().as_str(),
        pending_authentication.expires_at(),
    )
    .execute(ex)
    .await.context("failed to create pending authentication")?;

    Ok(())
}

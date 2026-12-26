use crate::entities::session::session::Session;
use sqlx::PgExecutor;
use sqlx::types::ipnetwork::IpNetwork;

pub(crate) async fn create_user_session(
    ex: impl PgExecutor<'_>,
    session: &Session,
) -> Result<(), anyhow::Error> {
    let (mfa_method, mfa_verified_at) = session
        .mfa()
        .map(|m| (m.method().as_str(), m.verified_at()))
        .unzip();

    sqlx::query!(
        r#"
            INSERT INTO user_sessions (
                id,
                user_id,
                token_hash,
                expires_at,
                authenticated_at,
                primary_auth_method,
                mfa_verified_at,
                mfa_method,
                ip_address,
                user_agent
            ) VALUES (
                $1,
                $2,
                $3,
                $4,
                $5,
                $6,
                $7,
                $8,
                $9,
                $10
            );
        "#,
        session.id().as_uuid(),
        session.user_id().as_uuid(),
        session.token_hash().as_bytes(),
        session.expires_at(),
        session.authenticated_at(),
        session.primary_auth_method().as_str(),
        mfa_verified_at,
        mfa_method,
        IpNetwork::from(session.ip_address()),
        session.user_agent().as_str()
    )
    .execute(ex)
    .await?;

    Ok(())
}

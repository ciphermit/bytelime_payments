use sqlx::PgExecutor;
use crate::entities::session::session::Session;

pub async fn create_user_session(
    ex: impl PgExecutor<'_>,
    session: Session
) -> Result<(), anyhow::Error>  {
    /*
        We need:
        1) user_id
        2) token_hash
        9) expires_at
        5) authenticated_at
        3) primary_auth_method
        6) mfa_verified_at
        4) mfa_method

        7) ip_address
        8) user_agent
    */


    let (mfa_method, mfa_verified_at) = session
        .mfa()
        .map(|m| (m.method().as_str(), m.verified_at()))
        .unzip();

    let _ = sqlx::query!(
        r#"
            INSERT INTO user_sessions (
                user_id,
                token_hash,
                expires_at,
                authenticated_at,
                primary_auth_method,
                mfa_verified_at,
                mfa_method,

            ) VALUES (
                $1,
                $2,
                $3,
                $4,
                $5,
                $6,
                $7
            );
        "#,
        session.user_id().as_uuid(),
        session.token_hash().as_bytes(),
        session.expires_at(),
        session.authenticated_at(),
        session.primary_auth_method().as_str(),
        mfa_verified_at,
        mfa_method
    ).execute(ex).await?;

    Ok(())
}
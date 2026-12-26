use crate::db::identity::create_security_event::create_security_event;
use crate::db::identity::find_session_by_token_hash::find_session_by_token_hash;
use crate::db::identity::update_session::update_session;
use crate::security::security_event::SecurityEvent;
use crate::vo::identity::user_agent::UserAgent;
use crate::vo::session::session_token::SessionToken;
use anyhow::Context;
use sqlx::PgPool;
use std::net::IpAddr;

#[derive(Clone)]
pub struct LogoutUserUc {
    pool: PgPool,
}

#[derive(Debug, thiserror::Error)]
pub enum LogoutError {
    #[error("Internal error")]
    Internal(#[from] anyhow::Error),

    #[error("Invalid session")]
    InvalidSession,
}

pub struct LogoutCommand {
    pub session_token: SessionToken,
    pub ip_address: IpAddr,
    pub user_agent: UserAgent,
}

impl LogoutUserUc {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn execute(&self, command: LogoutCommand) -> Result<(), LogoutError> {
        let session_token_hash = command.session_token.hash();

        let mut session = find_session_by_token_hash(&self.pool, &session_token_hash)
            .await?
            .ok_or(LogoutError::InvalidSession)?;

        session.revoke().map_err(|_| LogoutError::InvalidSession)?;

        let mut tx = self
            .pool
            .begin()
            .await
            .context("failed to start transaction")?;
        create_security_event(
            &mut *tx,
            Some(session.user_id()),
            command.ip_address,
            &command.user_agent,
            &SecurityEvent::Logout {
                session_id: session.id(),
            },
        )
        .await?;
        update_session(&mut *tx, &session).await?;
        tx.commit().await.context("failed to commit transaction")?;

        Ok(())
    }
}

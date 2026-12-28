use crate::db::identity::find_user_by_session_token_hash::find_user_by_session_token_hash;
use crate::vo::identity::display_name::DisplayName;
use crate::vo::identity::email::Email;
use crate::vo::identity::user_id::UserId;
use crate::vo::identity::user_status::UserStatus;
use crate::vo::session::session_id::SessionId;
use crate::vo::session::session_token::SessionToken;
use sqlx::PgPool;

#[derive(Debug, thiserror::Error)]
pub enum SessionAuthenticatorError {
    #[error("Session is invalid or expired")]
    InvalidSession,

    #[error("Account has been blocked")]
    UserBlocked,

    #[error("Internal error")]
    Internal(#[from] anyhow::Error),
}
#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    pub id: UserId,
    pub display_name: DisplayName,
    pub email: Email,
    pub status: UserStatus,
    pub session_id: SessionId,
}

#[derive(Clone)]
pub struct SessionAuthenticator {
    pool: PgPool,
}

impl SessionAuthenticator {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn authenticate(
        &self,
        session_token: &SessionToken,
    ) -> Result<AuthenticatedUser, SessionAuthenticatorError> {
        let user = find_user_by_session_token_hash(&self.pool, &session_token.hash())
            .await?
            .ok_or(SessionAuthenticatorError::InvalidSession)?;

        if user.user_status == UserStatus::Blocked {
            return Err(SessionAuthenticatorError::UserBlocked);
        }

        Ok(AuthenticatedUser {
            id: user.user_id,
            display_name: user.user_display_name,
            email: user.user_email,
            status: user.user_status,
            session_id: user.session_id,
        })
    }
}

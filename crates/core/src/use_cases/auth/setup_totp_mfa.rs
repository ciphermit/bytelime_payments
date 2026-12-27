use crate::db::identity::find_active_user_authenticators::find_active_user_authenticators;
use crate::session::authenticator::AuthenticatedUser;
use crate::vo::identity::mfa_method::MfaMethod;
use sqlx::PgPool;

#[derive(Debug, thiserror::Error)]
pub enum SetupTotpMfaError {
    #[error("TOTP MFA already enabled")]
    AlreadyEnabled,

    #[error("Internal server error")]
    Internal(#[from] anyhow::Error),
}

pub struct SetupTotpMfaCommand {
    pub authenticated_user: AuthenticatedUser,
}

#[derive(Clone)]
pub struct SetupTotpMfaUc {
    pool: PgPool,
}

impl SetupTotpMfaUc {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn execute(&self, command: SetupTotpMfaCommand) -> Result<(), SetupTotpMfaError> {
        let user_authenticators =
            find_active_user_authenticators(&self.pool, command.authenticated_user.id).await?;

        let has_totp_mfa = user_authenticators.contains(&MfaMethod::Totp);

        if has_totp_mfa {
            return Err(SetupTotpMfaError::AlreadyEnabled);
        }

        //

        Ok(())
    }
}

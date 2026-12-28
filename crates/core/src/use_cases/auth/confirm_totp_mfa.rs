use crate::db::identity::find_authenticator_for_mfa_confirm::find_authenticator_for_mfa_confirm;
use crate::session::authenticator::AuthenticatedUser;
use crate::vo::identity::authenticator_id::AuthenticatorId;
use crate::vo::identity::user_agent::UserAgent;
use sqlx::PgPool;
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum ConfirmTotpMfaError {
    #[error("Invalid authenticator id")]
    InvalidAuthenticatorId,
}

#[derive(Clone)]
pub struct ConfirmTotpMfaUc {
    pool: PgPool,
}

pub struct ConfirmTotpMfaCommand {
    pub authenticated_user: AuthenticatedUser,
    pub ip_address: IpAddr,
    pub user_agent: UserAgent,
    pub authenticator_id: String,
    pub totp_value: String,
}

impl ConfirmTotpMfaUc {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn execute(
        &self,
        command: &ConfirmTotpMfaCommand,
    ) -> Result<(), ConfirmTotpMfaError> {
        let authenticator_id = AuthenticatorId::from(
            Uuid::try_parse(&command.authenticator_id)
                .map_err(|_| ConfirmTotpMfaError::InvalidAuthenticatorId)?,
        );

        Ok(())
    }
}

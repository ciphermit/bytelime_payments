use crate::security::secret_cipher::SecretCipher;
use crate::session::authenticator::AuthenticatedUser;
use crate::vo::identity::user_agent::UserAgent;
use sqlx::PgPool;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Debug, thiserror::Error)]
pub enum VerifyTotpMfaError {
    #[error("Invalid TOTP code")]
    InvalidCode,
}

#[derive(Clone)]
pub struct VerifyTotpMfaUc {
    pool: PgPool,
    secret_cipher: Arc<SecretCipher>,
}

pub struct VerifyTotpMfaCommand {
    pub authenticated_user: AuthenticatedUser,
    pub ip_address: IpAddr,
    pub user_agent: UserAgent,
    pub totp_value: String,
}

impl VerifyTotpMfaUc {
    pub fn new(pool: PgPool, secret_cipher: Arc<SecretCipher>) -> Self {
        Self {
            pool,
            secret_cipher,
        }
    }

    pub async fn execute(&self, command: &VerifyTotpMfaCommand) -> Result<(), VerifyTotpMfaError> {
        Ok(())
    }
}

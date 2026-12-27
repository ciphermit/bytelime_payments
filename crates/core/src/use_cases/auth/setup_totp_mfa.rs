use crate::db::identity::create_user_authenticator::create_user_authenticator;
use crate::db::identity::find_active_user_authenticators::find_active_user_authenticators;
use crate::entities::identity::user_authenticator::{NewUserAuthenticator, UserAuthenticator};
use crate::security::secret_cipher::{SecretCipher, SecretCipherError};
use crate::security::totp_secret::TotpSecret;
use crate::session::authenticator::AuthenticatedUser;
use crate::vo::identity::authenticator_id::AuthenticatorId;
use crate::vo::identity::mfa_method::MfaMethod;
use sqlx::PgPool;
use std::sync::Arc;

#[derive(Debug, thiserror::Error)]
pub enum SetupTotpMfaError {
    #[error("TOTP MFA already enabled")]
    AlreadyEnabled,

    #[error("Internal server error")]
    Internal(#[from] anyhow::Error),

    #[error("Secret cipher error")]
    SecretCipher(#[from] SecretCipherError),
}

pub struct SetupTotpMfaCommand {
    pub authenticated_user: AuthenticatedUser,
}

#[derive(Clone)]
pub struct SetupTotpMfaUc {
    pool: PgPool,
    secret_cipher: Arc<SecretCipher>,
}

impl SetupTotpMfaUc {
    pub fn new(pool: PgPool, secret_cipher: Arc<SecretCipher>) -> Self {
        Self {
            pool,
            secret_cipher,
        }
    }

    pub async fn execute(&self, command: SetupTotpMfaCommand) -> Result<(), SetupTotpMfaError> {
        let user_authenticators =
            find_active_user_authenticators(&self.pool, command.authenticated_user.id).await?;

        let has_totp_mfa = user_authenticators.contains(&MfaMethod::Totp);

        if has_totp_mfa {
            return Err(SetupTotpMfaError::AlreadyEnabled);
        }
        let authenticator_id = AuthenticatorId::new();
        let totp_secret = TotpSecret::generate();
        let encrypted = self
            .secret_cipher
            .encrypt(totp_secret.as_bytes(), &authenticator_id)?;

        let authenticator = UserAuthenticator::new(NewUserAuthenticator {
            kind: MfaMethod::Totp,
            id: authenticator_id,
            user_id: command.authenticated_user.id,
        });

        create_user_authenticator(&self.pool, &authenticator).await?;

        // let totp_secret =
        /*

        */

        Ok(())
    }
}

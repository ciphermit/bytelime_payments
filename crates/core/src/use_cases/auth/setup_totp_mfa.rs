use crate::db::identity::create_security_event::create_security_event;
use crate::db::identity::create_totp_credential::create_totp_credential;
use crate::db::identity::create_user_authenticator::create_user_authenticator;
use crate::db::identity::delete_unconfirmed_user_authenticators::delete_unconfirmed_user_authenticators;
use crate::db::identity::find_active_user_authenticators::find_active_user_authenticators;
use crate::db::identity::lock_user::lock_user;
use crate::entities::identity::user_authenticator::{NewUserAuthenticator, UserAuthenticator};
use crate::security::secret_cipher::{SecretCipher, SecretCipherError};
use crate::security::security_event::SecurityEvent;
use crate::security::totp_secret::{TotpError, TotpSecret};
use crate::session::authenticator::AuthenticatedUser;
use crate::vo::identity::authenticator_id::AuthenticatorId;
use crate::vo::identity::mfa_method::MfaMethod;
use crate::vo::identity::user_agent::UserAgent;
use anyhow::Context;
use secrecy::SecretString;
use sqlx::PgPool;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Debug, thiserror::Error)]
pub enum SetupTotpMfaError {
    #[error("TOTP MFA already enabled")]
    AlreadyEnabled,

    #[error("Internal server error")]
    Internal(#[from] anyhow::Error),

    #[error("Secret cipher error")]
    SecretCipher(#[from] SecretCipherError),

    #[error("TOTP generation failed")]
    Totp(#[from] TotpError),
}

pub struct SetupTotpMfaCommand {
    pub authenticated_user: AuthenticatedUser,
    pub user_agent: UserAgent,
    pub ip_address: IpAddr,
}

#[derive(Clone)]
pub struct SetupTotpMfaUc {
    pool: PgPool,
    secret_cipher: Arc<SecretCipher>,
}

pub struct SetupTotpMfaPayload {
    authenticator_id: String,
}

impl SetupTotpMfaUc {
    pub fn new(pool: PgPool, secret_cipher: Arc<SecretCipher>) -> Self {
        Self {
            pool,
            secret_cipher,
        }
    }

    pub async fn execute(
        &self,
        command: SetupTotpMfaCommand,
    ) -> Result<SetupTotpMfaUcOutcome, SetupTotpMfaError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .context("failed to start transaction")?;

        lock_user(&mut *tx, command.authenticated_user.id).await?;

        let user_authenticators =
            find_active_user_authenticators(&mut *tx, command.authenticated_user.id).await?;

        let has_totp_mfa = user_authenticators.contains(&MfaMethod::Totp);

        if has_totp_mfa {
            return Err(SetupTotpMfaError::AlreadyEnabled);
        }

        let authenticator_id = AuthenticatorId::new();
        let totp_secret = TotpSecret::generate();
        let provisioning_uri = totp_secret.provisioning_uri(&command.authenticated_user.email)?;
        let base32 = totp_secret.to_base32();
        let encrypted = self
            .secret_cipher
            .encrypt(totp_secret.as_bytes(), &authenticator_id)?;

        let authenticator = UserAuthenticator::new(NewUserAuthenticator {
            kind: MfaMethod::Totp,
            id: authenticator_id,
            user_id: command.authenticated_user.id,
        });

        delete_unconfirmed_user_authenticators(
            &mut *tx,
            command.authenticated_user.id,
            MfaMethod::Totp,
        )
        .await?;
        create_user_authenticator(&mut *tx, &authenticator).await?;
        create_totp_credential(
            &mut *tx,
            &authenticator_id,
            &encrypted,
            TotpSecret::ALGORITHM,
            TotpSecret::DIGITS,
            TotpSecret::PERIOD_SECONDS,
        )
        .await?;
        create_security_event(
            &mut *tx,
            Some(command.authenticated_user.id),
            command.ip_address,
            &command.user_agent,
            &SecurityEvent::MfaSetupStarted {
                authenticator_id,
                method: MfaMethod::Totp,
                session_id: command.authenticated_user.session_id,
            },
        )
        .await?;
        tx.commit().await.context("failed to commit transaction")?;

        Ok(SetupTotpMfaUcOutcome {
            authenticator_id,
            provisioning_uri,
            base32,
        })
    }
}

pub struct SetupTotpMfaUcOutcome {
    pub authenticator_id: AuthenticatorId,
    pub provisioning_uri: SecretString,
    pub base32: SecretString,
}

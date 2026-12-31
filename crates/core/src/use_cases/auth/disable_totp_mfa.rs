use crate::db::identity::create_security_event::create_security_event;
use crate::db::identity::delete_totp_credential::delete_totp_credential;
use crate::db::identity::find_active_session::find_active_session;
use crate::db::identity::find_confirmed_totp::find_confirmed_totp;
use crate::db::identity::lock_user::lock_user;
use crate::db::identity::revoke_recovery_codes::revoke_recovery_codes;
use crate::db::identity::update_user_authenticator::update_user_authenticator;
use crate::db::identity::use_recovery_code::use_recovery_code;
use crate::security::recovery_code_hasher::RecoveryCodeHasher;
use crate::security::secret_cipher::{SecretCipher, SecretCipherError};
use crate::security::security_event::SecurityEvent;
use crate::security::totp_secret::{TotpError, TotpSecret};
use crate::session::authenticator::AuthenticatedUser;
use crate::vo::identity::mfa_method::MfaMethod;
use crate::vo::identity::recovery_code::RecoveryCode;
use crate::vo::identity::user_agent::UserAgent;
use anyhow::Context;
use secrecy::{ExposeSecret, SecretString};
use sqlx::PgPool;
use std::net::IpAddr;
use std::sync::Arc;
use time::OffsetDateTime;

#[derive(Debug, thiserror::Error)]
pub enum DisableTotpMfaError {
    #[error("Session is no longer active")]
    InvalidSession,

    #[error("TOTP MFA is not enabled")]
    NotEnabled,

    #[error("Invalid MFA proof")]
    InvalidProof,

    #[error("Internal Server Error")]
    Internal(#[from] anyhow::Error),

    #[error("Secret cipher error")]
    SecretCipher(#[from] SecretCipherError),

    #[error("TOTP check failed")]
    Totp(#[from] TotpError),
}

#[derive(Clone)]
pub struct DisableTotpMfaUc {
    pool: PgPool,
    secret_cipher: Arc<SecretCipher>,
    recovery_code_hasher: Arc<RecoveryCodeHasher>,
}

pub enum DisableTotpMfaProof {
    Totp(SecretString),
    RecoveryCode(SecretString),
}

pub struct DisableTotpMfaCommand {
    pub authenticated_user: AuthenticatedUser,
    pub ip_address: IpAddr,
    pub user_agent: UserAgent,
    pub proof: DisableTotpMfaProof,
}

impl DisableTotpMfaUc {
    pub fn new(
        pool: PgPool,
        secret_cipher: Arc<SecretCipher>,
        recovery_code_hasher: Arc<RecoveryCodeHasher>,
    ) -> Self {
        Self {
            pool,
            secret_cipher,
            recovery_code_hasher,
        }
    }

    pub async fn execute(
        &self,
        command: &DisableTotpMfaCommand,
    ) -> Result<(), DisableTotpMfaError> {
        let user_id = command.authenticated_user.id;
        let session_id = command.authenticated_user.session_id;
        let now = OffsetDateTime::now_utc();

        let mut tx = self
            .pool
            .begin()
            .await
            .context("failed to start transaction")?;

        lock_user(&mut *tx, user_id).await?;

        find_active_session(&mut *tx, session_id, user_id)
            .await?
            .ok_or(DisableTotpMfaError::InvalidSession)?;

        let confirmed_totp = find_confirmed_totp(&mut *tx, user_id)
            .await?
            .ok_or(DisableTotpMfaError::NotEnabled)?;

        let mut authenticator = confirmed_totp.authenticator;
        let authenticator_id = authenticator.id();

        let is_valid_proof = match &command.proof {
            DisableTotpMfaProof::Totp(value) => {
                let secret_bytes = self
                    .secret_cipher
                    .decrypt(&confirmed_totp.secret, &authenticator_id)?;

                TotpSecret::from_bytes(secret_bytes)
                    .matching_counter(
                        value.expose_secret(),
                        now,
                        confirmed_totp.last_accepted_counter,
                    )?
                    .is_some()
            }
            DisableTotpMfaProof::RecoveryCode(value) => match RecoveryCode::parse(value) {
                Ok(code) => {
                    let code_hash = self.recovery_code_hasher.hash(&code, user_id);
                    use_recovery_code(&mut *tx, user_id, &code_hash, now).await?
                }
                Err(_) => false,
            },
        };

        if !is_valid_proof {
            create_security_event(
                &mut *tx,
                Some(user_id),
                command.ip_address,
                &command.user_agent,
                &SecurityEvent::MfaDisableFailed {
                    authenticator_id,
                    method: MfaMethod::Totp,
                    session_id,
                },
            )
            .await?;

            tx.commit().await.context("failed to commit transaction")?;

            return Err(DisableTotpMfaError::InvalidProof);
        }

        authenticator
            .revoke(now)
            .context("failed to revoke authenticator")?;
        update_user_authenticator(&mut *tx, &authenticator).await?;
        delete_totp_credential(&mut *tx, &authenticator_id).await?;
        revoke_recovery_codes(&mut *tx, user_id, now).await?;

        create_security_event(
            &mut *tx,
            Some(user_id),
            command.ip_address,
            &command.user_agent,
            &SecurityEvent::MfaDisabled {
                authenticator_id,
                method: MfaMethod::Totp,
                session_id,
            },
        )
        .await?;

        tx.commit().await.context("failed to commit transaction")?;

        Ok(())
    }
}

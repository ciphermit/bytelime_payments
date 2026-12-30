use crate::db::identity::count_mfa_disable_failures::count_mfa_disable_failures;
use crate::db::identity::create_security_event::create_security_event;
use crate::db::identity::delete_totp_credential::delete_totp_credential;
use crate::db::identity::find_active_session::find_active_session;
use crate::db::identity::find_confirmed_totp::find_confirmed_totp;
use crate::db::identity::lock_user::lock_user;
use crate::db::identity::revoke_recovery_codes::revoke_recovery_codes;
use crate::db::identity::update_session::update_session;
use crate::db::identity::update_user_authenticator::update_user_authenticator;
use crate::security::secret_cipher::{SecretCipher, SecretCipherError};
use crate::security::security_event::SecurityEvent;
use crate::security::totp_secret::{TotpError, TotpSecret};
use crate::session::authenticator::AuthenticatedUser;
use crate::vo::identity::mfa_method::MfaMethod;
use crate::vo::identity::user_agent::UserAgent;
use anyhow::Context;
use sqlx::PgPool;
use std::net::IpAddr;
use std::sync::Arc;
use time::OffsetDateTime;

const MAX_FAILURES_PER_SESSION: i64 = 5;

#[derive(Debug, thiserror::Error)]
pub enum DisableTotpMfaError {
    #[error("Session is no longer active")]
    InvalidSession,

    #[error("TOTP MFA is not enabled")]
    NotEnabled,

    #[error("Invalid TOTP code")]
    InvalidCode,

    #[error("Session has been revoked after too many invalid codes")]
    TooManyFailures,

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
}

pub struct DisableTotpMfaCommand {
    pub authenticated_user: AuthenticatedUser,
    pub ip_address: IpAddr,
    pub user_agent: UserAgent,
    pub totp_value: String,
}

impl DisableTotpMfaUc {
    pub fn new(pool: PgPool, secret_cipher: Arc<SecretCipher>) -> Self {
        Self {
            pool,
            secret_cipher,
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

        let mut session = find_active_session(&mut *tx, session_id, user_id)
            .await?
            .ok_or(DisableTotpMfaError::InvalidSession)?;

        let confirmed_totp = find_confirmed_totp(&mut *tx, user_id)
            .await?
            .ok_or(DisableTotpMfaError::NotEnabled)?;

        let mut authenticator = confirmed_totp.authenticator;
        let authenticator_id = authenticator.id();

        let secret_bytes = self
            .secret_cipher
            .decrypt(&confirmed_totp.secret, &authenticator_id)?;

        let is_valid_code = TotpSecret::from_bytes(secret_bytes)
            .matching_counter(
                &command.totp_value,
                now,
                confirmed_totp.last_accepted_counter,
            )?
            .is_some();

        if !is_valid_code {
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

            let failures = count_mfa_disable_failures(&mut *tx, user_id, session_id).await?;
            let has_too_many_failures = failures >= MAX_FAILURES_PER_SESSION;

            if has_too_many_failures {
                session.revoke().context("failed to revoke session")?;
                update_session(&mut *tx, &session).await?;
            }

            tx.commit().await.context("failed to commit transaction")?;

            return Err(if has_too_many_failures {
                DisableTotpMfaError::TooManyFailures
            } else {
                DisableTotpMfaError::InvalidCode
            });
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

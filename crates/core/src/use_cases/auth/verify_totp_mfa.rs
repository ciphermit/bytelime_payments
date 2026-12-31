use crate::db::identity::create_security_event::create_security_event;
use crate::db::identity::create_user_session::create_user_session;
use crate::db::identity::find_confirmed_totp::find_confirmed_totp;
use crate::db::identity::find_pending_auth_by_token_hash::find_pending_auth_by_token_hash;
use crate::db::identity::lock_user::lock_user;
use crate::db::identity::update_pending_authentication::update_pending_authentication;
use crate::db::identity::update_totp_last_accepted_counter::update_totp_last_accepted_counter;
use crate::db::identity::use_recovery_code::use_recovery_code;
use crate::entities::session::pending_authentication::PendingAuthenticationError;
use crate::entities::session::session::{CompletedMfa, NewSession, Session};
use crate::security::recovery_code_hasher::RecoveryCodeHasher;
use crate::security::secret_cipher::{SecretCipher, SecretCipherError};
use crate::security::secure_token::TokenError;
use crate::security::security_event::{MfaContext, SecurityEvent};
use crate::security::totp_secret::{TotpError, TotpSecret};
use crate::vo::identity::mfa_method::MfaMethod;
use crate::vo::identity::recovery_code::RecoveryCode;
use crate::vo::identity::user_agent::UserAgent;
use crate::vo::session::pending_authentication_token::PendingAuthenticationToken;
use crate::vo::session::session_id::SessionId;
use crate::vo::session::session_token::SessionToken;
use anyhow::Context;
use secrecy::{ExposeSecret, SecretString};
use sqlx::PgPool;
use std::net::IpAddr;
use std::sync::Arc;
use time::OffsetDateTime;

#[derive(Debug, thiserror::Error)]
pub enum VerifyTotpMfaError {
    #[error("Invalid MFA proof")]
    InvalidProof,

    #[error("Unauthenticated")]
    Unauthenticated,

    #[error("Internal Server Error")]
    Internal(#[from] anyhow::Error),

    #[error(transparent)]
    PendingAuthentication(#[from] PendingAuthenticationError),

    #[error("TOTP MFA is disabled")]
    TOTPDisabled,

    #[error("Secret cipher error")]
    SecretCipher(#[from] SecretCipherError),

    #[error("TOTP check failed")]
    Totp(#[from] TotpError),

    #[error(transparent)]
    SessionToken(#[from] TokenError),
}

#[derive(Clone)]
pub struct VerifyTotpMfaUc {
    pool: PgPool,
    secret_cipher: Arc<SecretCipher>,
    recovery_code_hasher: Arc<RecoveryCodeHasher>,
}

pub enum VerifyTotpMfaProof {
    Totp(SecretString),
    RecoveryCode(SecretString),
}

pub struct VerifyTotpMfaCommand {
    pub ip_address: IpAddr,
    pub user_agent: UserAgent,
    pub proof: VerifyTotpMfaProof,
    pub pending_authentication_token: PendingAuthenticationToken,
}

impl VerifyTotpMfaUc {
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
        command: &VerifyTotpMfaCommand,
    ) -> Result<SessionToken, VerifyTotpMfaError> {
        let now = OffsetDateTime::now_utc();

        let mut tx = self
            .pool
            .begin()
            .await
            .context("failed to start transaction")?;

        let mut pending_authentication =
            find_pending_auth_by_token_hash(&mut *tx, &command.pending_authentication_token.hash())
                .await?
                .ok_or(VerifyTotpMfaError::Unauthenticated)?;

        pending_authentication.ensure_active(now)?;

        let user_id = pending_authentication.user_id();

        lock_user(&mut *tx, user_id).await?;

        let confirmed_totp = find_confirmed_totp(&mut *tx, user_id)
            .await?
            .ok_or(VerifyTotpMfaError::TOTPDisabled)?;

        let authenticator_id = confirmed_totp.authenticator.id();

        let is_valid_proof = match &command.proof {
            VerifyTotpMfaProof::Totp(value) => {
                let secret_bytes = self
                    .secret_cipher
                    .decrypt(&confirmed_totp.secret, &authenticator_id)?;

                let accepted_counter = TotpSecret::from_bytes(secret_bytes).matching_counter(
                    value.expose_secret(),
                    now,
                    confirmed_totp.last_accepted_counter,
                )?;

                if let Some(counter) = accepted_counter {
                    update_totp_last_accepted_counter(&mut *tx, &authenticator_id, counter).await?;
                }

                accepted_counter.is_some()
            }
            VerifyTotpMfaProof::RecoveryCode(value) => match RecoveryCode::parse(value) {
                Ok(code) => {
                    let code_hash = self.recovery_code_hasher.hash(&code, user_id);
                    use_recovery_code(&mut *tx, user_id, &code_hash, now).await?
                }
                Err(_) => false,
            },
        };

        if !is_valid_proof {
            pending_authentication.register_attempt(now)?;
            update_pending_authentication(&mut *tx, &pending_authentication).await?;
            create_security_event(
                &mut *tx,
                Some(user_id),
                command.ip_address,
                &command.user_agent,
                &SecurityEvent::MfaVerificationFailed {
                    pending_authentication_id: pending_authentication.id(),
                    method: MfaMethod::Totp,
                },
            )
            .await?;
            tx.commit().await.context("failed to commit transaction")?;
            return Err(VerifyTotpMfaError::InvalidProof);
        }

        pending_authentication.consume(now)?;
        update_pending_authentication(&mut *tx, &pending_authentication).await?;

        let session_token = SessionToken::generate()?;
        let session = Session::new(NewSession {
            id: SessionId::new(),
            user_id,
            token_hash: session_token.hash(),
            ip_address: command.ip_address,
            user_agent: command.user_agent.clone(),
            expires_at: now + Session::LIFETIME,
            authenticated_at: now,
            primary_auth_method: pending_authentication.primary_auth_method(),
            mfa: Some(CompletedMfa::new(MfaMethod::Totp, now)),
        });

        create_user_session(&mut *tx, &session).await?;
        create_security_event(
            &mut *tx,
            Some(user_id),
            command.ip_address,
            &command.user_agent,
            &SecurityEvent::LoginSucceeded {
                session_id: session.id(),
                primary_auth_method: session.primary_auth_method(),
                mfa: Some(MfaContext {
                    method: MfaMethod::Totp,
                    pending_authentication_id: pending_authentication.id(),
                }),
            },
        )
        .await?;

        tx.commit().await.context("failed to commit transaction")?;

        Ok(session_token)
    }
}

use crate::db::identity::confirm_user_authenticator::confirm_user_authenticator;
use crate::db::identity::create_recovery_codes::create_recovery_codes;
use crate::db::identity::create_security_event::create_security_event;
use crate::db::identity::create_user_session::create_user_session;
use crate::db::identity::find_active_session::find_active_session;
use crate::db::identity::find_unconfirmed_totp::find_unconfirmed_totp;
use crate::db::identity::lock_user::lock_user;
use crate::db::identity::revoke_user_sessions::revoke_user_sessions;
use crate::db::identity::update_totp_last_accepted_counter::update_totp_last_accepted_counter;
use crate::entities::session::session::{CompletedMfa, NewSession, Session};
use crate::security::recovery_code_hasher::RecoveryCodeHasher;
use crate::security::secret_cipher::{SecretCipher, SecretCipherError};
use crate::security::secure_token::TokenError;
use crate::security::security_event::SecurityEvent;
use crate::security::totp_secret::{TotpError, TotpSecret};
use crate::session::authenticator::AuthenticatedUser;
use crate::vo::identity::authenticator_id::AuthenticatorId;
use crate::vo::identity::mfa_method::MfaMethod;
use crate::vo::identity::recovery_code::{RecoveryCode, RecoveryCodeError};
use crate::vo::identity::user_agent::UserAgent;
use crate::vo::session::session_id::SessionId;
use crate::vo::session::session_token::SessionToken;
use anyhow::Context;
use sqlx::PgPool;
use std::net::IpAddr;
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum ConfirmTotpMfaError {
    #[error("Invalid authenticator id")]
    InvalidAuthenticatorId,

    #[error("Session is no longer active")]
    InvalidSession,

    #[error("Authenticator not found")]
    AuthenticatorNotFound,

    #[error("Internal Server Error")]
    Internal(#[from] anyhow::Error),

    #[error("Invalid TOTP code")]
    InvalidCode,

    #[error("Secret cipher error")]
    SecretCipher(#[from] SecretCipherError),

    #[error("TOTP check failed")]
    Totp(#[from] TotpError),

    #[error(transparent)]
    RecoveryCode(#[from] RecoveryCodeError),

    #[error(transparent)]
    SessionToken(#[from] TokenError),
}

#[derive(Clone)]
pub struct ConfirmTotpMfaUc {
    pool: PgPool,
    secret_cipher: Arc<SecretCipher>,
    recovery_code_hasher: Arc<RecoveryCodeHasher>,
}

pub struct ConfirmTotpMfaCommand {
    pub authenticated_user: AuthenticatedUser,
    pub ip_address: IpAddr,
    pub user_agent: UserAgent,
    pub authenticator_id: String,
    pub totp_value: String,
}

pub struct ConfirmTotpMfaOutcome {
    pub recovery_codes: Vec<RecoveryCode>,
    pub session_token: SessionToken,
}

impl ConfirmTotpMfaUc {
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
        command: &ConfirmTotpMfaCommand,
    ) -> Result<ConfirmTotpMfaOutcome, ConfirmTotpMfaError> {
        let authenticator_id = AuthenticatorId::from(
            Uuid::try_parse(&command.authenticator_id)
                .map_err(|_| ConfirmTotpMfaError::InvalidAuthenticatorId)?,
        );

        let now = OffsetDateTime::now_utc();

        let mut tx = self
            .pool
            .begin()
            .await
            .context("failed to start transaction")?;

        lock_user(&mut *tx, command.authenticated_user.id).await?;

        let current_session = find_active_session(
            &mut *tx,
            command.authenticated_user.session_id,
            command.authenticated_user.id,
        )
        .await?
        .ok_or(ConfirmTotpMfaError::InvalidSession)?;

        let unconfirmed_totp = find_unconfirmed_totp(
            &mut *tx,
            authenticator_id,
            command.authenticated_user.id,
            now - TotpSecret::CONFIRMATION_LIFETIME,
        )
        .await?
        .ok_or(ConfirmTotpMfaError::AuthenticatorNotFound)?;

        let secret_bytes = self
            .secret_cipher
            .decrypt(&unconfirmed_totp.secret, &authenticator_id)?;

        let counter = TotpSecret::from_bytes(secret_bytes)
            .matching_counter(&command.totp_value, now)?
            .ok_or(ConfirmTotpMfaError::InvalidCode)?;

        let counter = i64::try_from(counter).context("TOTP counter out of range")?;
        confirm_user_authenticator(&mut *tx, &authenticator_id, Some(now)).await?;
        update_totp_last_accepted_counter(&mut *tx, &authenticator_id, counter).await?;

        let user_id = command.authenticated_user.id;
        let recovery_codes = RecoveryCode::generate_set()?;
        let code_hashes: Vec<_> = recovery_codes
            .iter()
            .map(|code| self.recovery_code_hasher.hash(code, user_id))
            .collect();
        create_recovery_codes(&mut *tx, user_id, &code_hashes).await?;

        revoke_user_sessions(&mut *tx, user_id, now).await?;

        let session_token = SessionToken::generate()?;
        let session = Session::new(NewSession {
            id: SessionId::new(),
            user_id,
            token_hash: session_token.hash(),
            ip_address: command.ip_address,
            user_agent: command.user_agent.clone(),
            expires_at: current_session.expires_at,
            authenticated_at: current_session.authenticated_at,
            primary_auth_method: current_session.primary_auth_method,
            mfa: Some(CompletedMfa::new(MfaMethod::Totp, now)),
        });
        create_user_session(&mut *tx, &session).await?;

        create_security_event(
            &mut *tx,
            Some(command.authenticated_user.id),
            command.ip_address,
            &command.user_agent,
            &SecurityEvent::MfaEnabled {
                authenticator_id,
                method: MfaMethod::Totp,
                session_id: command.authenticated_user.session_id,
            },
        )
        .await?;

        tx.commit().await.context("failed to commit transaction")?;
        Ok(ConfirmTotpMfaOutcome {
            recovery_codes,
            session_token,
        })
    }
}

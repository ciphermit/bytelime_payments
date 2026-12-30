use crate::db::identity::create_user_session::create_user_session;
use crate::db::identity::find_user_for_password_login::find_user_for_password_login;
use crate::entities::session::pending_authentication::{
    NewPendingAuthentication, PendingAuthentication,
};
use crate::entities::session::session::{NewSession, Session};
use crate::security::password_hashing::{PasswordHashingError, verify_password};
use crate::vo::identity::auth_method::AuthMethod;
use crate::vo::identity::email::{Email, EmailError};
use crate::vo::identity::password::{Password, PasswordError};
use crate::vo::identity::user_agent::UserAgent;

use crate::db::identity::create_pending_authentication::create_pending_authentication;
use crate::db::identity::find_active_user_authenticators::find_active_user_authenticators;
use crate::db::identity::lock_user::lock_user;
use crate::security::secure_token::TokenError;
use crate::vo::session::pending_authentication_id::PendingAuthenticationId;
use crate::vo::session::pending_authentication_token::PendingAuthenticationToken;
use crate::vo::session::session_id::SessionId;
use crate::vo::session::session_token::SessionToken;

use crate::db::identity::create_security_event::create_security_event;
use crate::security::security_event::{LoginFailureReason, SecurityEvent};
use crate::vo::identity::user_status::UserStatus;
use anyhow::Context;
use secrecy::SecretString;
use sqlx::PgPool;
use std::net::IpAddr;
use time::{Duration, OffsetDateTime};

pub struct LoginWithPasswordCommand {
    pub email: String,
    pub password: SecretString,
    pub ip_address: IpAddr,
    pub user_agent: UserAgent,
}

#[derive(Clone)]
pub struct LoginWithPasswordUc {
    pool: PgPool,
}

#[derive(Debug, thiserror::Error)]
pub enum LoginWithPasswordError {
    #[error("User not found")]
    NotFound,

    #[error("Incorrect password")]
    IncorrectPassword,

    #[error("Internal error")]
    Internal(#[from] anyhow::Error),

    #[error(transparent)]
    InvalidEmail(#[from] EmailError),

    #[error(transparent)]
    InvalidPassword(#[from] PasswordError),

    #[error(transparent)]
    Hashing(#[from] PasswordHashingError),

    #[error(transparent)]
    SessionToken(#[from] TokenError),

    #[error("Account has been blocked")]
    UserBlocked,
}

impl LoginWithPasswordUc {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn execute(
        &self,
        command: LoginWithPasswordCommand,
    ) -> Result<LoginWithPasswordOutcome, LoginWithPasswordError> {
        let email = Email::parse(&command.email)?;
        let password = Password::parse(command.password)?;

        let Some(existing_user) = find_user_for_password_login(&self.pool, &email).await? else {
            create_security_event(
                &self.pool,
                None,
                command.ip_address,
                &command.user_agent,
                &SecurityEvent::LoginFailed {
                    primary_auth_method: AuthMethod::Password,
                    reason: LoginFailureReason::UserNotFound,
                },
            )
            .await?;
            return Err(LoginWithPasswordError::IncorrectPassword);
        };

        let is_correct_password = verify_password(&password, &existing_user.password_hash).await?;

        if !is_correct_password {
            create_security_event(
                &self.pool,
                Some(existing_user.user_id),
                command.ip_address,
                &command.user_agent,
                &SecurityEvent::LoginFailed {
                    primary_auth_method: AuthMethod::Password,
                    reason: LoginFailureReason::IncorrectPassword,
                },
            )
            .await?;
            return Err(LoginWithPasswordError::IncorrectPassword);
        }

        if existing_user.user_status == UserStatus::Blocked {
            return Err(LoginWithPasswordError::UserBlocked);
        }

        let now = OffsetDateTime::now_utc();
        let mut tx = self
            .pool
            .begin()
            .await
            .context("failed to start transaction")?;

        // Without the lock, MFA could be enabled between this check and the creation
        // of the session, leaving an active session that never passed MFA.
        lock_user(&mut *tx, existing_user.user_id).await?;

        let allowed_mfa_methods =
            find_active_user_authenticators(&mut *tx, existing_user.user_id).await?;

        if allowed_mfa_methods.is_empty() {
            let session_token = SessionToken::generate()?;
            let session_id = SessionId::new();

            let session = Session::new(NewSession {
                id: session_id,
                user_id: existing_user.user_id,
                token_hash: session_token.hash(),
                ip_address: command.ip_address,
                user_agent: command.user_agent,
                expires_at: now + Duration::days(Session::LIFETIME.whole_days()),
                authenticated_at: now,
                primary_auth_method: AuthMethod::Password,
                mfa: None,
            });

            create_user_session(&mut *tx, &session).await?;
            create_security_event(
                &mut *tx,
                Some(existing_user.user_id),
                command.ip_address,
                session.user_agent(),
                &SecurityEvent::LoginSucceeded {
                    session_id,
                    primary_auth_method: AuthMethod::Password,
                    mfa: None,
                },
            )
            .await?;

            tx.commit().await.context("failed to commit transaction")?;
            return Ok(LoginWithPasswordOutcome::Authenticate { session_token });
        };

        let pending_auth_token = PendingAuthenticationToken::generate()?;
        let pending_authentication_id = PendingAuthenticationId::new();

        let pending_authentication = PendingAuthentication::new(NewPendingAuthentication {
            id: pending_authentication_id,
            ip_address: command.ip_address,
            user_agent: command.user_agent,
            token_hash: pending_auth_token.hash(),
            expires_at: now + Duration::minutes(PendingAuthentication::LIFETIME.whole_minutes()),
            primary_auth_method: AuthMethod::Password,
            user_id: existing_user.user_id,
            allowed_mfa_methods: allowed_mfa_methods.clone(),
        });

        create_pending_authentication(&mut *tx, &pending_authentication).await?;
        create_security_event(
            &mut *tx,
            Some(existing_user.user_id),
            command.ip_address,
            pending_authentication.user_agent(),
            &SecurityEvent::MfaChallengeIssued {
                allowed_mfa_methods,
                pending_authentication_id,
                primary_auth_method: AuthMethod::Password,
            },
        )
        .await?;
        tx.commit().await.context("failed to commit transaction")?;

        Ok(LoginWithPasswordOutcome::MfaRequired { pending_auth_token })
    }
}

#[derive(Debug)]
pub enum LoginWithPasswordOutcome {
    Authenticate {
        session_token: SessionToken,
    },
    MfaRequired {
        pending_auth_token: PendingAuthenticationToken,
    },
}

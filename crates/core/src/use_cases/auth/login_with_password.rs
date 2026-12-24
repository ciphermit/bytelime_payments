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
use crate::vo::identity::user_id::UserId;

use crate::db::identity::create_pending_authentication::create_pending_authentication;
use crate::db::identity::find_active_user_authenticators::find_active_user_authenticators;
use crate::security::secure_token::TokenError;
use crate::vo::session::pending_authentication_id::PendingAuthenticationId;
use crate::vo::session::pending_authentication_token::PendingAuthenticationToken;
use crate::vo::session::session_id::SessionId;
use crate::vo::session::session_token::SessionToken;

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
    DatabaseError(#[from] sqlx::Error),

    #[error(transparent)]
    InvalidEmail(#[from] EmailError),

    #[error(transparent)]
    InvalidPassword(#[from] PasswordError),

    #[error(transparent)]
    HashingError(#[from] PasswordHashingError),

    #[error(transparent)]
    SessionTokenError(#[from] TokenError),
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

        let existing_user = find_user_for_password_login(&self.pool, &email)
            .await?
            .ok_or(LoginWithPasswordError::NotFound)?;

        let is_correct_password = verify_password(&password, &existing_user.password_hash).await?;

        if !is_correct_password {
            return Err(LoginWithPasswordError::IncorrectPassword);
        }

        let now = OffsetDateTime::now_utc();
        let allowed_mfa_methods =
            find_active_user_authenticators(&self.pool, &existing_user.user_id).await?;

        if allowed_mfa_methods.is_empty() {
            let session_token = SessionToken::generate()?;

            let session = Session::new(NewSession {
                id: SessionId::new(),
                user_id: existing_user.user_id,
                token_hash: session_token.hash(),
                ip_address: command.ip_address,
                user_agent: command.user_agent,
                expires_at: now + Duration::days(Session::LIFETIME.whole_days()),
                authenticated_at: now,
                primary_auth_method: AuthMethod::Password,
                mfa: None,
            });

            create_user_session(&self.pool, &session).await?;

            return Ok(LoginWithPasswordOutcome::Authenticate {
                session_token,
                user_id: existing_user.user_id,
            });
        };

        let pending_auth_token = PendingAuthenticationToken::generate()?;
        let pending_authentication = PendingAuthentication::new(NewPendingAuthentication {
            id: PendingAuthenticationId::new(),
            ip_address: command.ip_address,
            user_agent: command.user_agent,
            token_hash: pending_auth_token.hash(),
            expires_at: now + Duration::minutes(PendingAuthentication::LIFETIME.whole_minutes()),
            primary_auth_method: AuthMethod::Password,
            user_id: existing_user.user_id,
            allowed_mfa_methods,
        });

        create_pending_authentication(&self.pool, pending_authentication).await?;

        Ok(LoginWithPasswordOutcome::MfaRequired { pending_auth_token })
    }
}

#[derive(Debug)]
pub enum LoginWithPasswordOutcome {
    Authenticate {
        user_id: UserId,
        session_token: SessionToken,
    },
    MfaRequired {
        pending_auth_token: PendingAuthenticationToken,
    },
}

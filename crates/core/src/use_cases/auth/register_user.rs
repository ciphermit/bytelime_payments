use crate::db::identity::create_user::create_user;
use crate::db::identity::create_user_session::create_user_session;
use crate::db::identity::email_exists::email_exists;
use crate::entities::session::session::{NewSession, Session};
use crate::security::password_hashing::{PasswordHashingError, hash_password};
use crate::security::secure_token::TokenError;
use crate::vo::identity::auth_method::AuthMethod;
use crate::vo::identity::user_agent::UserAgent;
use crate::vo::identity::user_id::UserId;
use crate::vo::identity::{
    display_name::{DisplayName, DisplayNameError},
    email::{Email, EmailError},
    password::{Password, PasswordError},
};
use crate::vo::session::session_id::SessionId;
use crate::vo::session::session_token::SessionToken;
use anyhow::Context;
use secrecy::SecretString;
use sqlx::PgPool;
use std::net::IpAddr;
use time::{Duration, OffsetDateTime};

#[derive(Debug, thiserror::Error)]
pub enum RegisterUserError {
    #[error(transparent)]
    InvalidEmail(#[from] EmailError),

    #[error(transparent)]
    InvalidPassword(#[from] PasswordError),

    #[error(transparent)]
    InvalidDisplayName(#[from] DisplayNameError),

    #[error("Email already exists")]
    EmailAlreadyExists,

    #[error(transparent)]
    HashingError(#[from] PasswordHashingError),

    #[error(transparent)]
    TokenError(#[from] TokenError),

    #[error("Internal error")]
    Internal(#[from] anyhow::Error),
}

#[derive(Debug)]
pub struct RegisterUserCommand {
    pub email: String,
    pub password: SecretString,
    pub display_name: String,
    pub ip_address: IpAddr,
    pub user_agent: UserAgent,
}

#[derive(Clone)]
pub struct RegisterUserUc {
    pool: PgPool,
}

impl RegisterUserUc {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn execute(
        &self,
        command: RegisterUserCommand,
    ) -> Result<SessionToken, RegisterUserError> {
        let email = Email::parse(&command.email)?;
        let password = Password::parse(command.password)?;
        let display_name = DisplayName::new(&command.display_name)?;

        let already_exists = email_exists(&self.pool, &email).await?;

        if already_exists {
            return Err(RegisterUserError::EmailAlreadyExists);
        }

        let password_hash = hash_password(&password).await?;

        let user_id = UserId::new();
        let session_id = SessionId::new();
        let session_token = SessionToken::generate()?;
        let now = OffsetDateTime::now_utc();

        let session = Session::new(NewSession {
            id: session_id,
            user_id,
            token_hash: session_token.hash(),
            ip_address: command.ip_address,
            user_agent: command.user_agent,
            expires_at: now + Duration::days(Session::LIFETIME.whole_days()),
            authenticated_at: now,
            primary_auth_method: AuthMethod::Password,
            mfa: None,
        });

        let mut tx = self
            .pool
            .begin()
            .await
            .context("failed to start transaction")?;
        create_user(&mut *tx, user_id, &email, &display_name, &password_hash).await?;
        create_user_session(&mut *tx, &session).await?;
        tx.commit().await.context("failed to commit transaction")?;

        Ok(session_token)
    }
}

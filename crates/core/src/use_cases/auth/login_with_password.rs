use std::net::IpAddr;
use secrecy::SecretString;
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use crate::db::identity::create_user_session::create_user_session;
use crate::db::identity::find_user_for_password_login::find_user_for_password_login;
use crate::db::identity::user_has_mfa::user_has_mfa;
use crate::entities::session::session::Session;
use crate::security::password_hashing::{verify_password, PasswordHashingError};
use crate::vo::identity::auth_method::AuthMethod;
use crate::vo::identity::email::{Email, EmailError};
use crate::vo::identity::password::{Password, PasswordError};
use crate::vo::identity::user_agent::UserAgent;
use crate::vo::identity::user_id::UserId;
use crate::vo::session::session_id::SessionId;
use crate::vo::session::session_token::{SessionToken, SessionTokenError};


pub struct LoginWithPasswordCommand {
    pub email: String,
    pub password: SecretString,
    pub ip_address: IpAddr,
    pub user_agent: UserAgent
}

#[derive(Clone)]
pub struct LoginWithPasswordUc {
    pool: PgPool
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
    SessionTokenError(#[from] SessionTokenError),
}

impl LoginWithPasswordUc {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool
        }
    }

    pub async fn execute(&self, command: LoginWithPasswordCommand) -> Result<LoginWithPasswordOutcome, LoginWithPasswordError>{
        let email = Email::parse(&command.email)?;
        let password = Password::parse(command.password)?;

        let existing_user = find_user_for_password_login(&self.pool, &email)
            .await?
            .ok_or(LoginWithPasswordError::NotFound)?;

        let is_correct_password = verify_password(
            &password,
            &existing_user.password_hash,
        ).await?;

        if !is_correct_password {
            return Err(LoginWithPasswordError::IncorrectPassword);
        }

        let has_mfa = user_has_mfa(&self.pool, &existing_user.user_id).await?;


        if !has_mfa {
            let session_token = SessionToken::generate()?;
            let now = OffsetDateTime::now_utc();

            let session = Session::new(
                SessionId::new(),
                existing_user.user_id,
                session_token.hash(),
                command.ip_address,
                command.user_agent,
                now + Duration::days(Session::LIFETIME.whole_days()),
                now,
                AuthMethod::Password,
                None
            );
            
            create_user_session(&self.pool, session).await?;
            
            return Ok(LoginWithPasswordOutcome::Authenticate {
                session_token,
                user_id: existing_user.user_id
            });
        };

        Ok(LoginWithPasswordOutcome::MfaRequired)
    }
}

#[derive(Debug)]
pub enum LoginWithPasswordOutcome {
    Authenticate {
        user_id: UserId,
        session_token: SessionToken,
    },
    MfaRequired
}
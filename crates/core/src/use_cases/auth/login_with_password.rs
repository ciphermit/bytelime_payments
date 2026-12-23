use std::net::IpAddr;
use secrecy::SecretString;
use sqlx::PgPool;
use crate::db::identity::find_user_for_password_login::find_user_for_password_login;
use crate::db::identity::user_has_mfa::user_has_mfa;
use crate::security::password_hashing::{verify_password, PasswordHashingError};
use crate::vo::identity::email::{Email, EmailError};
use crate::vo::identity::password::{Password, PasswordError};
use crate::vo::identity::user_agent::UserAgent;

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
}

impl LoginWithPasswordUc {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool
        }
    }

    pub async fn execute(&self, command: LoginWithPasswordCommand) -> Result<(), LoginWithPasswordError>{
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

        /*
            1) If user does not have mfa we return required_action: "authenticate"
        */

        Ok(())
    }
}


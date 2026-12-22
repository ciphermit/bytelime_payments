use secrecy::SecretString;
use sqlx::PgPool;

use crate::{
    vo::identity::{
        display_name::{DisplayName, DisplayNameError},
        email::{Email, EmailError},
        password::{Password, PasswordError},
    },
};
use crate::db::identity::create_user::create_user;
use crate::db::identity::email_exists::email_exists;
use crate::security::password::{PasswordHasher, PasswordHashingError};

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
    Database(#[from] sqlx::Error),

    #[error(transparent)]
    HashingError(#[from] PasswordHashingError)
}

#[derive(Debug)]
pub struct RegisterUserCommand {
    pub email: String,
    pub password: SecretString,
    pub display_name: String,
}

#[derive(Clone)]
pub struct RegisterUserUc {
    pool: PgPool,
}

impl RegisterUserUc {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn execute(&self, command: RegisterUserCommand) -> Result<(), RegisterUserError> {
        let email = Email::parse(&command.email)?;
        let password = Password::parse(command.password)?;
        let display_name = DisplayName::new(&command.display_name)?;

        let already_exists = email_exists(&self.pool, &email).await?;

        if already_exists {
            return Err(RegisterUserError::EmailAlreadyExists);
        }

        let password_hash = PasswordHasher::hash(&password).await?;

        create_user(&self.pool, email, display_name, password_hash).await?;

        Ok(())
    }
}

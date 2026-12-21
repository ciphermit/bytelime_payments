use secrecy::SecretString;
use sqlx::PgPool;

use crate::{
    db::identity::{create_user, email_exists},
    vo::identity::{
        display_name::{DisplayName, DisplayNameError},
        email::{Email, EmailError},
        password::{Password, PasswordError},
        password_hash::PasswordHash,
    },
};

#[derive(Debug, thiserror::Error)]
pub enum RegisterUserError {
    #[error(transparent)]
    InvalidEmail(#[from] EmailError),

    #[error(transparent)]
    InvalidPassword(#[from] PasswordError),

    #[error(transparent)]
    InvalidDisplayName(#[from] DisplayNameError),

    #[error(transparent)]
    UnexpectedError(#[from] sqlx::Error),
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

        if !already_exists {}

        let password_hash = PasswordHash::from_password(password);

        let _ = create_user(&self.pool, email, display_name, password_hash).await?;

        /*
           1) Check if email already exists in the database
           2) Chech if user with related email exists in the database
           3) Create user_email record
           4) Create user_record
        */

        Ok(())
    }
}

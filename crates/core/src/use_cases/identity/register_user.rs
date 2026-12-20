use secrecy::SecretString;
use serde::Serialize;
use sqlx::PgPool;

use crate::vo::identity::{
    display_name::{DisplayName, DisplayNameError},
    email::{Email, EmailError},
    password::{Password, PasswordError},
};

#[derive(Serialize, Debug, thiserror::Error)]
pub enum RegisterUserError {
    #[error(transparent)]
    InvalidEmail(#[from] EmailError),

    #[error(transparent)]
    InvalidPassword(#[from] PasswordError),

    #[error(transparent)]
    InvalidDisplayName(#[from] DisplayNameError),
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

        Ok(())
    }
}

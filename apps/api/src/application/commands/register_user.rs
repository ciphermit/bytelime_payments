use std::sync::Arc;

use secrecy::SecretString;
use serde::Serialize;

use crate::{
    application::ports::{
        password_hasher::PasswordHasher,
        user_repository::{UserRepository, UserRepositoryError},
    },
    domain::user::{
        display_name::{DisplayName, DisplayNameError},
        email::{Email, EmailError},
        password::{Password, PasswordError},
    },
};

#[derive(Serialize, Debug, thiserror::Error)]
pub enum RegisterUserError {
    #[error(transparent)]
    InvalidEmail(#[from] EmailError),

    #[error(transparent)]
    InvalidPassword(#[from] PasswordError),

    #[error(transparent)]
    InvalidDisplayName(#[from] DisplayNameError),

    #[error(transparent)]
    InvalidRequest(#[from] UserRepositoryError),
}

#[derive(Debug)]
pub struct RegisterUserCommand {
    pub email: String,
    pub password: SecretString,
    pub display_name: String,
}

pub struct RegisterUserUc {
    users: Arc<dyn UserRepository>,
    password_hasher: Arc<dyn PasswordHasher>,
}

impl RegisterUserUc {
    pub fn new(users: Arc<dyn UserRepository>, password_hasher: Arc<dyn PasswordHasher>) -> Self {
        Self {
            users,
            password_hasher,
        }
    }

    pub async fn execute(&self, command: RegisterUserCommand) -> Result<(), RegisterUserError> {
        let email = Email::parse(&command.email)?;
        let password = Password::parse(command.password)?;
        let display_name = DisplayName::new(&command.display_name)?;

        let user_exists = self.users.exists_by_email(&email).await?;

        // код сохранения пользователя
        Ok(())
    }
}

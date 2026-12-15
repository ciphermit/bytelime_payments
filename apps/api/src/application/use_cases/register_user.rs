use std::sync::Arc;

use crate::{
    application::ports::{password_hasher::PasswordHasher, user_repository::UserRepository},
    domain::user::{display_name::DisplayName, email::Email, password::Password},
};

pub enum RegisterUserError {}

#[derive(Debug)]
pub struct RegisterUserCommand {
    pub email: Email,
    pub password: Password,
    pub display_name: DisplayName,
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
        Ok(())
    }
}

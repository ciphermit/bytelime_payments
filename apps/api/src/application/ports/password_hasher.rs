use async_trait::async_trait;

use crate::domain::user::{password::Password, password_hash::PasswordHash};

#[derive(Debug, thiserror::Error)]
pub enum PasswordHasherError {
    #[error("Password hashing failed")]
    Failed,
}

#[async_trait]
pub trait PasswordHasher: Send + Sync {
    async fn hash(&self, password: Password) -> Result<PasswordHash, PasswordHasherError>;
}

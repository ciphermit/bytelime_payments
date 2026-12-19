use async_trait::async_trait;
use serde::Serialize;

use crate::domain::user::email::Email;

#[derive(Debug, Serialize, thiserror::Error)]
pub enum UserRepositoryError {
    #[error("User repository request failed")]
    RequestFailed,
}

#[async_trait]
pub trait UserRepository: Send + Sync {
    async fn exists_by_email(&self, email: &Email) -> Result<bool, UserRepositoryError>;
}

use async_trait::async_trait;

use crate::domain::user::email::Email;

#[derive(Debug, thiserror::Error)]

pub enum UserRepositoryError {}

#[async_trait]
pub trait UserRepository: Send + Sync {
    async fn exists_by_email(&self, email: &Email) -> Result<bool, UserRepositoryError>;
}

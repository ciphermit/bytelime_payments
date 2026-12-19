use async_trait::async_trait;

use crate::application::ports::user_repository::UserRepository;

#[derive(Debug, thiserror::Error)]
pub enum UnitOfWorkError {
    #[error("Failed to begin transaction")]
    BeginFailed,

    #[error("Failed to commit transaction")]
    CommitFailed,
}

#[async_trait]
pub trait UnitOfWork: Send + Sync {
    async fn begin(&self) -> Result<Box<dyn UnitOfWorkTransaction>, UnitOfWorkError>;
}

#[async_trait]
pub trait UnitOfWorkTransaction: Send + Sync {
    fn users(&self) -> &dyn UserRepository;

    async fn commit(self: Box<Self>) -> Result<(), UnitOfWorkError>;
}

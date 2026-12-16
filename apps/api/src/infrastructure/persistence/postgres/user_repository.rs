use async_trait::async_trait;
use sqlx::PgPool;

use crate::{
    application::ports::user_repository::{UserRepository, UserRepositoryError},
    domain::user::email::Email,
};

pub struct PgUserRepository {
    pool: PgPool,
}

impl PgUserRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl UserRepository for PgUserRepository {
    async fn exists_by_email(&self, email: &Email) -> Result<bool, UserRepositoryError> {
        Ok(true)
    }
}

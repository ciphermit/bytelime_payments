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
        match sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (
                SELECT 1 FROM user_emails WHERE email = $1
            )",
        )
        .bind(&email.to_string())
        .fetch_one(&self.pool)
        .await
        {
            Ok(val) => Ok(val),
            Err(err) => Err(UserRepositoryError::RequestFailed),
        }
    }
}

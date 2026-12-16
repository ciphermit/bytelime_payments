use sqlx::PgPool;
use std::sync::Arc;

use crate::{
    application::{
        ports::{password_hasher::PasswordHasher, user_repository::UserRepository},
        use_cases::register_user_uc::RegisterUserUc,
    },
    infrastructure::{
        persistence::postgres::user_repository::PgUserRepository,
        security::argon2_hasher::Argon2PasswordHasher,
    },
};

pub struct AppState {
    pub register_user_uc: RegisterUserUc,
}

pub fn create_app_state(db_pool: PgPool) -> Arc<AppState> {
    let user_repo: Arc<dyn UserRepository> = Arc::new(PgUserRepository::new(db_pool));
    let password_hasher: Arc<dyn PasswordHasher> = Arc::new(Argon2PasswordHasher {});

    let register_user_uc = RegisterUserUc::new(user_repo.clone(), password_hasher.clone());

    Arc::new(AppState { register_user_uc })
}

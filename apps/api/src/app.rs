use axum;
use sqlx::PgPool;
use tracing::info;

use std::sync::Arc;

use crate::{
    application::{
        commands::register_user::RegisterUserUc,
        ports::{password_hasher::PasswordHasher, user_repository::UserRepository},
    },
    infrastructure::{
        persistence::postgres::repositories::user_repository::PgUserRepository,
        security::argon2_hasher::Argon2PasswordHasher,
    },
};

use crate::{config::AppConfig, infrastructure::persistence::postgres::pool::create_pool};

use crate::presentation::http;

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("Database initialization failed")]
    Database(#[from] sqlx::Error),

    #[error("Failed to bind TCP listener")]
    TcpListener(#[from] std::io::Error),
}

pub struct App {
    config: AppConfig,
    db_pool: PgPool,
}

pub struct AppState {
    pub register_user_uc: RegisterUserUc,
}

pub fn create_app_state(db_pool: PgPool) -> Arc<AppState> {
    let user_repo: Arc<dyn UserRepository> = Arc::new(PgUserRepository::new(db_pool));
    let password_hasher: Arc<dyn PasswordHasher> = Arc::new(Argon2PasswordHasher {});

    let register_user_uc = RegisterUserUc::new(user_repo.clone(), password_hasher.clone());

    Arc::new(AppState { register_user_uc })
}

impl App {
    pub async fn new(app_config: AppConfig) -> Result<Self, AppError> {
        let db_pool = create_pool(&app_config.db).await?;

        Ok(Self {
            config: app_config,
            db_pool,
        })
    }

    pub async fn run(self) -> Result<(), AppError> {
        let addr = (self.config.app_host, self.config.app_port);
        let env = &self.config.environment.clone();
        let listener = tokio::net::TcpListener::bind(&addr).await?;

        let app_state = create_app_state(self.db_pool);
        let router = http::create_router(app_state);

        info!("Running on http://{}:{} (env: {:?})", &addr.0, &addr.1, env);
        axum::serve(listener, router).await?;

        Ok(())
    }
}

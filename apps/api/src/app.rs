use axum;
use secrecy::ExposeSecret;
use sqlx::PgPool;
use tracing::info;

use crate::{
    config::AppConfig,
    db::{self},
    router::create_router,
};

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

#[derive(Clone)]
pub struct AppState {
    config: AppConfig,
    db_pool: PgPool,
}

impl App {
    pub async fn new(app_config: AppConfig) -> Result<Self, AppError> {
        let db_pool = db::create_pool(&app_config.db).await?;

        Ok(Self {
            config: app_config,
            db_pool,
        })
    }

    pub async fn run(self) -> Result<(), AppError> {
        let addr = (self.config.app_host, self.config.app_port);

        let listener = tokio::net::TcpListener::bind(addr).await?;

        let app_state = AppState {
            db_pool: self.db_pool,
            config: self.config,
        };

        let router = create_router(app_state);

        axum::serve(listener, router).await?;

        Ok(())
    }
}

use std::sync::Arc;

use axum;
use sqlx::PgPool;
use tracing::info;

use crate::{
    config::AppConfig,
    db::{self},
};

use crate::adapters::http;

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
    pub config: AppConfig,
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
        let env = &self.config.environment.clone();
        let listener = tokio::net::TcpListener::bind(&addr).await?;

        let app_state = Arc::new(AppState {
            db_pool: self.db_pool,
            config: self.config,
        });

        let router = http::create_router(app_state);

        info!("Running on http://{}:{} (env: {:?})", &addr.0, &addr.1, env);
        axum::serve(listener, router).await?;

        Ok(())
    }
}

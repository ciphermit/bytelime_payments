use bytelime_payments_core::{db, use_cases::identity::register_user};
use tracing::info;

use crate::{config::AppConfig, presentation::http};

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("Database initialization failed")]
    Database(#[from] sqlx::Error),

    #[error("Failed to bind TCP listener")]
    TcpListener(#[from] std::io::Error),
}

#[derive(Clone)]
pub struct AppState {
    pub register_user: register_user::RegisterUserUc,
}

pub struct App {
    config: AppConfig,
    state: AppState,
}

impl App {
    pub async fn new(config: AppConfig) -> Result<Self, AppError> {
        let pool = db::connect(&config.db).await?;
        let state = AppState {
            register_user: register_user::RegisterUserUc,
        };
        Ok(Self { config, state })
    }

    pub async fn run(self) -> Result<(), AppError> {
        let addr = (self.config.server.host, self.config.server.port);
        let listener = tokio::net::TcpListener::bind(addr).await?;
        let router = http::create_router(self.state);

        info!(
            "Running on http://{}:{} (env: {:?})",
            addr.0, addr.1, self.config.environment
        );
        axum::serve(listener, router).await?;
        Ok(())
    }
}

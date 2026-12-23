use std::net::SocketAddr;
use bytelime_payments_core::{db, use_cases::auth::register_user::RegisterUserUc};
use tracing::info;
use bytelime_payments_core::use_cases::auth::login_with_password::LoginWithPasswordUc;
use crate::{config::AppConfig, presentation};

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("Database initialization failed")]
    Database(#[from] sqlx::Error),

    #[error("Failed to bind TCP listener")]
    TcpListener(#[from] std::io::Error),
}

#[derive(Clone)]
pub struct AppState {
    pub register_user_uc: RegisterUserUc,
    pub login_with_password_uc: LoginWithPasswordUc
}

pub struct App {
    config: AppConfig,
    state: AppState,
}

impl App {
    pub async fn new(config: AppConfig) -> Result<Self, AppError> {
        let pool = db::pool::create_pool(&config.db).await?;

        let state = AppState {
            register_user_uc: RegisterUserUc::new(pool.clone()),
            login_with_password_uc: LoginWithPasswordUc::new(pool.clone()),
        };

        Ok(Self { config, state })
    }

    pub async fn run(self) -> Result<(), AppError> {
        let addr = (self.config.server.host, self.config.server.port);
        let listener = tokio::net::TcpListener::bind(addr).await?;
        let router = presentation::http::create_router(self.state);

        info!(
            "Running on http://{}:{} (env: {:?})",
            addr.0, addr.1, self.config.environment
        );
        axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await?;
        Ok(())
    }
}

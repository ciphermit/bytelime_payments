use crate::{config::AppConfig, presentation};
use bytelime_payments_core::security::recovery_code_hasher::{
    RecoveryCodeHasher, RecoveryCodeHasherError,
};
use bytelime_payments_core::security::secret_cipher::{SecretCipher, SecretCipherError};
use bytelime_payments_core::session::authenticator::SessionAuthenticator;
use bytelime_payments_core::use_cases::auth::confirm_totp_mfa::ConfirmTotpMfaUc;
use bytelime_payments_core::use_cases::auth::disable_totp_mfa::DisableTotpMfaUc;
use bytelime_payments_core::use_cases::auth::login_with_password::LoginWithPasswordUc;
use bytelime_payments_core::use_cases::auth::logout_user::LogoutUserUc;
use bytelime_payments_core::use_cases::auth::setup_totp_mfa::SetupTotpMfaUc;
use bytelime_payments_core::{db, use_cases::auth::register_user::RegisterUserUc};
use secrecy::SecretString;
use std::net::SocketAddr;
use std::sync::Arc;
use tracing::info;
use bytelime_payments_core::use_cases::auth::verify_totp_mfa::VerifyTotpMfaUc;

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("Database initialization failed")]
    Database(#[from] sqlx::Error),

    #[error("Failed to bind TCP listener")]
    TcpListener(#[from] std::io::Error),

    #[error("Failed to initialize secret cipher")]
    SecretCipher(#[from] SecretCipherError),

    #[error("Failed to initialize recovery code hasher")]
    RecoveryCodeHasher(#[from] RecoveryCodeHasherError),
}

#[derive(Clone)]
pub struct AppState {
    pub register_user_uc: RegisterUserUc,
    pub login_with_password_uc: LoginWithPasswordUc,
    pub logout_user_uc: LogoutUserUc,
    pub session_authenticator: SessionAuthenticator,
    pub setup_totp_mfa: SetupTotpMfaUc,
    pub confirm_totp_mfa: ConfirmTotpMfaUc,
    pub verify_totp_mfa: VerifyTotpMfaUc,
    pub disable_totp_mfa: DisableTotpMfaUc,
}

pub struct App {
    config: AppConfig,
    state: AppState,
}

impl App {
    pub async fn new(config: AppConfig) -> Result<Self, AppError> {
        let pool = db::pool::create_pool(&config.db).await?;
        let secret_cipher = Arc::new(SecretCipher::new(&SecretString::from(
            config.mfa.totp_secret.as_str(),
        ))?);
        let recovery_code_hasher =
            Arc::new(RecoveryCodeHasher::new(&config.mfa.recovery_code_key)?);

        let state = AppState {
            session_authenticator: SessionAuthenticator::new(pool.clone()),
            register_user_uc: RegisterUserUc::new(pool.clone()),
            login_with_password_uc: LoginWithPasswordUc::new(pool.clone()),
            logout_user_uc: LogoutUserUc::new(pool.clone()),
            setup_totp_mfa: SetupTotpMfaUc::new(pool.clone(), secret_cipher.clone()),
            confirm_totp_mfa: ConfirmTotpMfaUc::new(
                pool.clone(),
                secret_cipher.clone(),
                recovery_code_hasher.clone(),
            ),
            verify_totp_mfa: VerifyTotpMfaUc::new(
                pool.clone(),
                secret_cipher.clone(),
                recovery_code_hasher.clone(),
            ),
            disable_totp_mfa: DisableTotpMfaUc::new(
                pool.clone(),
                secret_cipher.clone(),
                recovery_code_hasher,
            ),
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
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await?;
        Ok(())
    }
}

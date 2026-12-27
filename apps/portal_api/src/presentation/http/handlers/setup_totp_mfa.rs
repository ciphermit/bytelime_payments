use crate::app::AppState;
use crate::presentation::http::extractors::current_user::CurrentUser;
use crate::presentation::http::extractors::user_agent::ExtractUserAgent;
use axum::Extension;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum_client_ip::ClientIp;
use bytelime_payments_core::session::authenticator::AuthenticatedUser;
use bytelime_payments_core::use_cases::auth::setup_totp_mfa::{
    SetupTotpMfaCommand, SetupTotpMfaError,
};

pub async fn setup_totp_mfa(
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    State(app_state): State<AppState>,
    ClientIp(ip_address): ClientIp,
    ExtractUserAgent(user_agent): ExtractUserAgent,
) -> impl IntoResponse {
    let uc = &app_state.setup_totp_mfa;

    let command = SetupTotpMfaCommand {
        authenticated_user: AuthenticatedUser {
            id: user.id,
            display_name: user.display_name,
            status: user.status,
            session_id: user.session_id,
        },
        ip_address,
        user_agent,
    };

    match uc.execute(command).await {
        Ok(_) => StatusCode::OK,
        Err(err) => match err {
            SetupTotpMfaError::AlreadyEnabled => StatusCode::CONFLICT,
            _other => StatusCode::INTERNAL_SERVER_ERROR,
        },
    }
}

use crate::app::AppState;
use crate::presentation::http::extractors::current_user::CurrentUser;
use crate::presentation::http::extractors::user_agent::ExtractUserAgent;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::{Extension, Json};
use axum_client_ip::ClientIp;
use bytelime_payments_core::use_cases::auth::setup_totp_mfa::{
    SetupTotpMfaCommand, SetupTotpMfaError,
};
use secrecy::ExposeSecret;
use serde_json::json;

pub async fn setup_totp_mfa(
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    State(app_state): State<AppState>,
    ClientIp(ip_address): ClientIp,
    ExtractUserAgent(user_agent): ExtractUserAgent,
) -> impl IntoResponse {
    let uc = &app_state.setup_totp_mfa;

    let command = SetupTotpMfaCommand {
        authenticated_user: user,
        ip_address,
        user_agent,
    };

    match uc.execute(command).await {
        Ok(outcome) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({
                 "authenticator_id": outcome.authenticator_id.to_string(),
                 "provisioning_uri": outcome.provisioning_uri.expose_secret(),
                 "base32": outcome.base32.expose_secret(),
            })),
        )
            .into_response(),
        Err(err) => {
            let (status, message) = match err {
                SetupTotpMfaError::AlreadyEnabled => {
                    (StatusCode::CONFLICT, "TOTP MFA is already enabled")
                }
                err => {
                    tracing::error!(?err, "TOTP MFA setup failed");
                    (StatusCode::INTERNAL_SERVER_ERROR, "Unexpected error")
                }
            };

            (status, Json(json!({ "error": message }))).into_response()
        }
    }
}

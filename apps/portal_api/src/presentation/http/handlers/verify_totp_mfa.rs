use crate::app::AppState;
use crate::presentation::http::extractors::current_user::CurrentUser;
use crate::presentation::http::extractors::user_agent::ExtractUserAgent;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use axum_client_ip::ClientIp;
use bytelime_payments_core::use_cases::auth::verify_totp_mfa::VerifyTotpMfaCommand;
use serde::Deserialize;

#[derive(Deserialize)]
pub struct ConfirmTotpMfaPayload {
    totp_value: String,
}

pub async fn verify_totp_mfa(
    Extension(CurrentUser(authenticated_user)): Extension<CurrentUser>,
    ClientIp(ip_address): ClientIp,
    ExtractUserAgent(user_agent): ExtractUserAgent,
    State(app_state): State<AppState>,
    Json(payload): Json<ConfirmTotpMfaPayload>,
) -> impl IntoResponse {
    let uc = app_state.verify_totp_mfa;

    match uc
        .execute(&VerifyTotpMfaCommand {
            authenticated_user,
            ip_address,
            user_agent,
            totp_value: payload.totp_value,
        })
        .await
    {
        Ok(_) => StatusCode::OK,
        Err(err) => StatusCode::BAD_REQUEST,
    }
}

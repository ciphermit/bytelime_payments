use crate::app::AppState;
use crate::presentation::http::extractors::current_user::CurrentUser;
use crate::presentation::http::extractors::user_agent::ExtractUserAgent;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use axum_client_ip::ClientIp;
use bytelime_payments_core::use_cases::auth::confirm_totp_mfa::ConfirmTotpMfaCommand;
use serde::Deserialize;

#[derive(Deserialize)]
pub struct ConfirmTotpMfaPayload {
    authenticator_id: String,
    totp_value: String,
}

pub async fn confirm_totp_mfa(
    Extension(CurrentUser(authenticated_user)): Extension<CurrentUser>,
    ClientIp(ip_address): ClientIp,
    ExtractUserAgent(user_agent): ExtractUserAgent,
    State(app_state): State<AppState>,
    Json(payload): Json<ConfirmTotpMfaPayload>,
) -> impl IntoResponse {
    let uc = app_state.confirm_totp_mfa;

    match uc
        .execute(&ConfirmTotpMfaCommand {
            authenticated_user,
            ip_address,
            user_agent,
            totp_value: payload.totp_value,
            authenticator_id: payload.authenticator_id,
        })
        .await
    {
        Ok(_) => StatusCode::OK,
        Err(err) => {
            tracing::error!(?err, "Failed to execute confirm mfa",);
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

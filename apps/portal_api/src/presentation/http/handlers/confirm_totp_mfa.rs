use crate::app::AppState;
use crate::presentation::http::extractors::current_user::CurrentUser;
use crate::presentation::http::extractors::user_agent::ExtractUserAgent;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::{Extension, Json};
use axum_client_ip::ClientIp;
use bytelime_payments_core::use_cases::auth::confirm_totp_mfa::{
    ConfirmTotpMfaCommand, ConfirmTotpMfaError,
};
use secrecy::ExposeSecret;
use serde::Deserialize;
use serde_json::json;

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
        Ok(outcome) => {
            let recovery_codes: Vec<String> = outcome
                .recovery_codes
                .iter()
                .map(|code| code.encode().expose_secret().to_owned())
                .collect();

            (
                StatusCode::OK,
                [(header::CACHE_CONTROL, "no-store")],
                Json(json!({ "recovery_codes": recovery_codes })),
            )
                .into_response()
        }
        Err(err) => {
            let (status, code) = match err {
                ConfirmTotpMfaError::InvalidAuthenticatorId => {
                    (StatusCode::BAD_REQUEST, "invalid_authenticator_id")
                }
                ConfirmTotpMfaError::AuthenticatorNotFound => {
                    (StatusCode::NOT_FOUND, "totp_setup_not_found")
                }
                ConfirmTotpMfaError::InvalidCode => {
                    (StatusCode::UNPROCESSABLE_ENTITY, "invalid_totp_code")
                }
                err => {
                    tracing::error!(?err, "Failed to confirm TOTP MFA");
                    (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
                }
            };

            (status, Json(json!({ "error": code }))).into_response()
        }
    }
}

use crate::app::AppState;
use crate::presentation::http::cookies::session_cookie;
use crate::presentation::http::extractors::current_user::CurrentUser;
use crate::presentation::http::extractors::user_agent::ExtractUserAgent;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use axum_client_ip::ClientIp;
use axum_extra::extract::CookieJar;
use bytelime_payments_core::use_cases::auth::disable_totp_mfa::{
    DisableTotpMfaCommand, DisableTotpMfaError,
};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
pub struct DisableTotpMfaPayload {
    totp_value: String,
}

pub async fn disable_totp_mfa(
    Extension(CurrentUser(authenticated_user)): Extension<CurrentUser>,
    cookie_jar: CookieJar,
    ClientIp(ip_address): ClientIp,
    ExtractUserAgent(user_agent): ExtractUserAgent,
    State(app_state): State<AppState>,
    Json(payload): Json<DisableTotpMfaPayload>,
) -> Response {
    let command = DisableTotpMfaCommand {
        authenticated_user,
        ip_address,
        user_agent,
        totp_value: payload.totp_value,
    };

    match app_state.disable_totp_mfa.execute(&command).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => {
            let (status, code, cookie_jar) = match err {
                DisableTotpMfaError::InvalidSession | DisableTotpMfaError::TooManyFailures => (
                    StatusCode::UNAUTHORIZED,
                    "invalid_session",
                    session_cookie::remove(cookie_jar),
                ),
                DisableTotpMfaError::NotEnabled => {
                    (StatusCode::CONFLICT, "totp_not_enabled", cookie_jar)
                }
                DisableTotpMfaError::InvalidCode => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_totp_code",
                    cookie_jar,
                ),
                err => {
                    tracing::error!(?err, "Failed to disable TOTP MFA");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        cookie_jar,
                    )
                }
            };

            (status, cookie_jar, Json(json!({ "error": code }))).into_response()
        }
    }
}

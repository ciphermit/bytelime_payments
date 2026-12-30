use crate::app::AppState;
use crate::presentation::http::cookies::{pending_auth_cookie, session_cookie};
use crate::presentation::http::extractors::user_agent::ExtractUserAgent;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum_client_ip::ClientIp;
use axum_extra::extract::CookieJar;
use bytelime_payments_core::entities::session::pending_authentication::PendingAuthenticationError;
use bytelime_payments_core::use_cases::auth::verify_totp_mfa::{
    VerifyTotpMfaCommand, VerifyTotpMfaError,
};
use bytelime_payments_core::vo::session::pending_authentication_token::PendingAuthenticationToken;
use secrecy::ExposeSecret;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
pub struct VerifyTotpMfaPayload {
    totp_value: String,
}

pub async fn verify_totp_mfa(
    cookie_jar: CookieJar,
    ClientIp(ip_address): ClientIp,
    ExtractUserAgent(user_agent): ExtractUserAgent,
    State(app_state): State<AppState>,
    Json(payload): Json<VerifyTotpMfaPayload>,
) -> Response {
    let Some(pending_authentication_token) =
        pending_auth_cookie::get(&cookie_jar).and_then(PendingAuthenticationToken::parse)
    else {
        return error(StatusCode::UNAUTHORIZED, "invalid_pending_authentication");
    };

    let uc = &app_state.verify_totp_mfa;

    let command = VerifyTotpMfaCommand {
        ip_address,
        user_agent,
        totp_value: payload.totp_value,
        pending_authentication_token,
    };

    match uc.execute(&command).await {
        Ok(session_token) => {
            let cookie_jar = pending_auth_cookie::remove(cookie_jar);
            let cookie_jar = session_cookie::set(
                cookie_jar,
                session_token.encode().expose_secret().to_string(),
            );

            (StatusCode::NO_CONTENT, cookie_jar).into_response()
        }
        Err(VerifyTotpMfaError::InvalidCode) => {
            error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_totp_code")
        }
        Err(VerifyTotpMfaError::TOTPDisabled) => error(StatusCode::CONFLICT, "totp_not_enabled"),

        Err(VerifyTotpMfaError::PendingAuthentication(
            PendingAuthenticationError::MaxAttemptsReached,
        )) => (
            pending_auth_cookie::remove(cookie_jar),
            error(StatusCode::UNAUTHORIZED, "max_attempts_reached"),
        )
            .into_response(),
        Err(VerifyTotpMfaError::Unauthenticated | VerifyTotpMfaError::PendingAuthentication(_)) => {
            (
                pending_auth_cookie::remove(cookie_jar),
                error(StatusCode::UNAUTHORIZED, "invalid_pending_authentication"),
            )
                .into_response()
        }
        Err(err) => {
            tracing::error!(?err, "failed to verify TOTP MFA");
            error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    }
}

fn error(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "error": code }))).into_response()
}

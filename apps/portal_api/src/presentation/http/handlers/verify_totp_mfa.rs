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
    VerifyTotpMfaCommand, VerifyTotpMfaError, VerifyTotpMfaProof,
};
use bytelime_payments_core::vo::session::pending_authentication_token::PendingAuthenticationToken;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyTotpMfaPayload {
    TotpValue(SecretString),
    RecoveryCode(SecretString),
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
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid_pending_authentication" })),
        )
            .into_response();
    };

    let uc = &app_state.verify_totp_mfa;

    let command = VerifyTotpMfaCommand {
        ip_address,
        user_agent,
        proof: payload.into(),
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
        Err(err) => {
            let (status, code, cookie_jar) = match err {
                VerifyTotpMfaError::InvalidProof => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_mfa_proof",
                    cookie_jar,
                ),
                VerifyTotpMfaError::TOTPDisabled => {
                    (StatusCode::CONFLICT, "totp_not_enabled", cookie_jar)
                }
                VerifyTotpMfaError::PendingAuthentication(
                    PendingAuthenticationError::MaxAttemptsReached,
                ) => (
                    StatusCode::UNAUTHORIZED,
                    "max_attempts_reached",
                    pending_auth_cookie::remove(cookie_jar),
                ),
                VerifyTotpMfaError::Unauthenticated
                | VerifyTotpMfaError::PendingAuthentication(_) => (
                    StatusCode::UNAUTHORIZED,
                    "invalid_pending_authentication",
                    pending_auth_cookie::remove(cookie_jar),
                ),
                err => {
                    tracing::error!(?err, "failed to verify TOTP MFA");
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

impl From<VerifyTotpMfaPayload> for VerifyTotpMfaProof {
    fn from(payload: VerifyTotpMfaPayload) -> Self {
        match payload {
            VerifyTotpMfaPayload::TotpValue(value) => Self::Totp(value),
            VerifyTotpMfaPayload::RecoveryCode(value) => Self::RecoveryCode(value),
        }
    }
}

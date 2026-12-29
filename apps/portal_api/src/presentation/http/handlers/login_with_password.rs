use crate::app::AppState;
use crate::presentation::http::cookies::{pending_auth_cookie, session_cookie};
use crate::presentation::http::extractors::user_agent::ExtractUserAgent;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum_client_ip::ClientIp;
use axum_extra::extract::cookie::CookieJar;
use bytelime_payments_core::use_cases::auth::login_with_password::{
    LoginWithPasswordCommand, LoginWithPasswordError, LoginWithPasswordOutcome,
};
use bytelime_payments_core::vo::identity::email::EmailError;
use bytelime_payments_core::vo::identity::password::PasswordError;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Deserialize)]
pub struct LoginWithPasswordPayload {
    pub email: String,
    pub password: SecretString,
}

pub async fn login_with_password(
    cookie_jar: CookieJar,
    ClientIp(ip_address): ClientIp,
    ExtractUserAgent(user_agent): ExtractUserAgent,
    State(app_state): State<AppState>,
    Json(payload): Json<LoginWithPasswordPayload>,
) -> Response {
    let uc = &app_state.login_with_password_uc;

    let command = LoginWithPasswordCommand {
        email: payload.email,
        password: payload.password,
        user_agent,
        ip_address,
    };

    match uc.execute(command).await {
        Ok(outcome) => match outcome {
            LoginWithPasswordOutcome::Authenticate { session_token } => {
                let cookie_jar = session_cookie::set(
                    cookie_jar,
                    session_token.encode().expose_secret().to_string(),
                );

                (
                    StatusCode::OK,
                    cookie_jar,
                    Json(LoginWithPasswordResponse::Authenticate),
                )
                    .into_response()
            }
            LoginWithPasswordOutcome::MfaRequired { pending_auth_token } => {
                let cookie_jar = pending_auth_cookie::set(
                    cookie_jar,
                    pending_auth_token.encode().expose_secret().to_string(),
                );

                (
                    StatusCode::OK,
                    cookie_jar,
                    Json(LoginWithPasswordResponse::MfaRequired),
                )
                    .into_response()
            }
        },
        Err(err) => {
            let (status, code) = match err {
                LoginWithPasswordError::InvalidEmail(EmailError::InvalidFormat) => {
                    (StatusCode::UNAUTHORIZED, "invalid_email")
                }
                LoginWithPasswordError::NotFound | LoginWithPasswordError::IncorrectPassword => {
                    (StatusCode::UNAUTHORIZED, "invalid_credentials")
                }
                LoginWithPasswordError::UserBlocked => (StatusCode::FORBIDDEN, "account_blocked"),
                LoginWithPasswordError::InvalidPassword(PasswordError::TooShort) => {
                    (StatusCode::UNPROCESSABLE_ENTITY, "password_too_short")
                }
                LoginWithPasswordError::InvalidPassword(PasswordError::TooLong) => {
                    (StatusCode::UNPROCESSABLE_ENTITY, "password_too_long")
                }
                err => {
                    tracing::error!(?err, "login failed");
                    (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
                }
            };

            (status, Json(json!({ "error": code }))).into_response()
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum LoginWithPasswordResponse {
    Authenticate,
    MfaRequired,
}

impl From<LoginWithPasswordOutcome> for LoginWithPasswordResponse {
    fn from(outcome: LoginWithPasswordOutcome) -> Self {
        match outcome {
            LoginWithPasswordOutcome::Authenticate { .. } => Self::Authenticate,
            LoginWithPasswordOutcome::MfaRequired { .. } => Self::MfaRequired,
        }
    }
}

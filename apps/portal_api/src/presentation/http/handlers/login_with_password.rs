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
        Err(err) => match err {
            LoginWithPasswordError::InvalidEmail(email) => (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": format!("Invalid email: {email}").to_string()})),
            )
                .into_response(),
            LoginWithPasswordError::NotFound | LoginWithPasswordError::IncorrectPassword => (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "Incorrect password".to_string()})),
            )
                .into_response(),
            LoginWithPasswordError::UserBlocked => (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "Account has been blocked".to_string()})),
            )
                .into_response(),
            LoginWithPasswordError::InvalidPassword(pass_err) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({"error": pass_err.to_string()})),
            )
                .into_response(),
            err => {
                tracing::error!(?err, "login failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "Unexpected Server Error".to_string()})),
                )
                    .into_response()
            }
        },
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
            LoginWithPasswordOutcome::Authenticate { session_token: _ } => Self::Authenticate,
            LoginWithPasswordOutcome::MfaRequired {
                pending_auth_token: _,
            } => Self::MfaRequired,
        }
    }
}

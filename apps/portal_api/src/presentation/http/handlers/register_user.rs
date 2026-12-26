use crate::app::AppState;
use crate::presentation::http::cookies::session_cookie;
use crate::presentation::http::extractors::user_agent::ExtractUserAgent;
use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use axum_client_ip::ClientIp;
use axum_extra::extract::CookieJar;
use bytelime_payments_core::use_cases::auth::register_user::{
    RegisterUserCommand, RegisterUserError,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Deserialize, Debug)]
pub struct RegisterUserPayload {
    pub email: String,
    pub password: SecretString,
    pub display_name: String,
}

#[derive(Serialize)]
pub struct RegisterUserResponse {
    pub success: bool,
}
pub async fn register_user(
    cookie_jar: CookieJar,
    ClientIp(ip_address): ClientIp,
    ExtractUserAgent(user_agent): ExtractUserAgent,
    State(app_state): State<AppState>,
    Json(payload): Json<RegisterUserPayload>,
) -> impl IntoResponse {
    let uc = &app_state.register_user_uc;

    let command = RegisterUserCommand {
        email: payload.email,
        password: payload.password,
        display_name: payload.display_name,
        ip_address,
        user_agent,
    };

    match uc.execute(command).await {
        Ok(session_token) => {
            let cookie_jar = session_cookie::set(
                cookie_jar,
                session_token.encode().expose_secret().to_string(),
            );

            (
                StatusCode::CREATED,
                cookie_jar,
                Json(json!(RegisterUserResponse { success: true })),
            )
        }
        Err(err) => {
            let (status, message) = match err {
                RegisterUserError::EmailAlreadyExists => (
                    StatusCode::CONFLICT,
                    "This email is already in use".to_string(),
                ),
                RegisterUserError::InvalidDisplayName(e) => {
                    (StatusCode::UNPROCESSABLE_ENTITY, e.to_string())
                }
                RegisterUserError::InvalidPassword(e) => {
                    (StatusCode::UNPROCESSABLE_ENTITY, e.to_string())
                }
                RegisterUserError::InvalidEmail(e) => {
                    (StatusCode::UNPROCESSABLE_ENTITY, e.to_string())
                }
                err => {
                    tracing::error!(?err, "registration failed");
                    (StatusCode::INTERNAL_SERVER_ERROR, "Unexpected error".to_string(),)
                },
            };

            (status, cookie_jar, Json(json!({ "error": message })))
        }
    }
}

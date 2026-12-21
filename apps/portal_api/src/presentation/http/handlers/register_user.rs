use crate::app::AppState;
use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use bytelime_payments_core::use_cases::auth::register_user::{RegisterUserCommand, RegisterUserError};
use secrecy::SecretString;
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
    State(app_state): State<AppState>,
    Json(payload): Json<RegisterUserPayload>,
) -> impl IntoResponse {
    let uc = &app_state.register_user_uc;

    let command = RegisterUserCommand {
        email: payload.email,
        password: payload.password,
        display_name: payload.display_name,
    };

    match uc.execute(command).await {
        Ok(()) => (
            StatusCode::CREATED,
            Json(json!(RegisterUserResponse { success: true })),
        ),
        Err(err) => {
            let (status, message) = match &err {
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
                other => (StatusCode::INTERNAL_SERVER_ERROR, "Unexpected error".to_string()),
            };

            (status, Json(json!({ "error": message })))
        }
    }
}

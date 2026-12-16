use crate::{
    adapters::http::state::AppState, application::use_cases::register_user_uc::RegisterUserCommand,
};
use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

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
    State(app_state): State<Arc<AppState>>,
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
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        ),
    }
}

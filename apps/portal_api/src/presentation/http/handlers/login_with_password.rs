use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use axum::response::IntoResponse;
use secrecy::SecretString;
use serde::{Serialize, Deserialize};
use serde_json::json;
use bytelime_payments_core::use_cases::auth::login_with_password::LoginWithPasswordCommand;
use crate::app::AppState;

#[derive(Deserialize, Debug)]
pub struct LoginWithPasswordPayload {
    pub email: String,
    pub password: SecretString,
}
pub async fn login_with_password(
    State(app_state): State<AppState>,
    Json(payload): Json<LoginWithPasswordPayload>
) -> impl IntoResponse {
    let uc = &app_state.login_with_password_uc;

    let command = LoginWithPasswordCommand {
        email: payload.email,
        password: payload.password,
    };

    match uc.execute(command).await {
        Ok(()) => (
            StatusCode::OK,
            Json(json!(LoginWithPasswordResponse {
                success: true
            })
        )),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!(LoginWithPasswordResponse {
                success: false
            })
        )),
    }
}

#[derive(Serialize)]
struct LoginWithPasswordResponse {
   pub success: bool,
}
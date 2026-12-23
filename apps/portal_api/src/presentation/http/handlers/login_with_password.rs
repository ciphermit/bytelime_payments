use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use axum::response::IntoResponse;
use axum_client_ip::ClientIp;
use secrecy::SecretString;
use serde::{Serialize, Deserialize};
use serde_json::json;
use bytelime_payments_core::use_cases::auth::login_with_password::LoginWithPasswordCommand;
use crate::app::AppState;
use crate::presentation::http::extractors::user_agent::ExtractUserAgent;

#[derive(Deserialize, Debug)]
pub struct LoginWithPasswordPayload {
    pub email: String,
    pub password: SecretString,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PostLoginAction {
    Authenticate,
}

pub async fn login_with_password(
    ClientIp(ip_address): ClientIp,
    ExtractUserAgent(user_agent): ExtractUserAgent,
    State(app_state): State<AppState>,
    Json(payload): Json<LoginWithPasswordPayload>,
) -> impl IntoResponse {
    let uc = &app_state.login_with_password_uc;

    let command = LoginWithPasswordCommand {
        email: payload.email,
        password: payload.password,
        user_agent,
        ip_address
    };

    match uc.execute(command).await {
        Ok(()) => (
            StatusCode::OK,
            Json(json!(LoginWithPasswordResponse {
                action: PostLoginAction::Authenticate
            })
        )),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "error": err.to_string()
            })
        )),
    }
}

#[derive(Serialize)]
struct LoginWithPasswordResponse {
   pub action: PostLoginAction,
}
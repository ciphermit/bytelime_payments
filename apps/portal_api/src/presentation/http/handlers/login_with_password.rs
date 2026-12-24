use crate::app::AppState;
use crate::presentation::http::cookies::session_cookie;
use crate::presentation::http::extractors::user_agent::ExtractUserAgent;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum_client_ip::ClientIp;
use axum_extra::extract::cookie::CookieJar;
use bytelime_payments_core::use_cases::auth::login_with_password::{
    LoginWithPasswordCommand, LoginWithPasswordOutcome,
};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Deserialize, Debug)]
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
            LoginWithPasswordOutcome::Authenticate {
                user_id,
                session_token,
            } => {
                let cookie_jar = session_cookie::set(cookie_jar, session_token.encode());

                (
                    StatusCode::OK,
                    cookie_jar,
                    Json(LoginWithPasswordResponse::Authenticate {
                        user_id: user_id.to_string(),
                    }),
                )
                    .into_response()
            }
            LoginWithPasswordOutcome::MfaRequired => (
                StatusCode::OK,
                Json(LoginWithPasswordResponse::from(outcome)),
            )
                .into_response(),
        },
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "error": err.to_string()
            })),
        )
            .into_response(),
    }
}

#[derive(Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum LoginWithPasswordResponse {
    Authenticate { user_id: String },
    MfaRequired,
}

impl From<LoginWithPasswordOutcome> for LoginWithPasswordResponse {
    fn from(outcome: LoginWithPasswordOutcome) -> Self {
        match outcome {
            LoginWithPasswordOutcome::Authenticate {
                user_id,
                session_token,
            } => Self::Authenticate {
                user_id: user_id.to_string(),
            },
            LoginWithPasswordOutcome::MfaRequired => Self::MfaRequired,
        }
    }
}

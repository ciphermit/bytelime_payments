use crate::app::AppState;
use crate::presentation::http::cookies::session_cookie;
use crate::presentation::http::extractors::user_agent::ExtractUserAgent;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum_client_ip::ClientIp;
use axum_extra::extract::CookieJar;
use bytelime_payments_core::use_cases::auth::logout_user::{LogoutCommand, LogoutError};
use bytelime_payments_core::vo::session::session_token::SessionToken;
use serde_json::json;

pub async fn logout(
    cookie_jar: CookieJar,
    State(app_state): State<AppState>,
    ClientIp(ip_address): ClientIp,
    ExtractUserAgent(user_agent): ExtractUserAgent,
) -> Response {
    let Some(session_token) = session_cookie::get(&cookie_jar).and_then(SessionToken::parse) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid_session" })),
        )
            .into_response();
    };

    let uc = &app_state.logout_user_uc;

    let command = LogoutCommand {
        session_token,
        ip_address,
        user_agent,
    };

    match uc.execute(command).await {
        Ok(_) => {
            let cookie_jar = session_cookie::remove(cookie_jar);
            (StatusCode::NO_CONTENT, cookie_jar).into_response()
        }
        Err(err) => {
            let (status, code, cookie_jar) = match err {
                LogoutError::InvalidSession => (
                    StatusCode::UNAUTHORIZED,
                    "invalid_session",
                    session_cookie::remove(cookie_jar),
                ),
                err => {
                    tracing::error!(?err, "logout failed");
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

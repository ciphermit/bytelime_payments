use crate::app::AppState;
use crate::presentation::http::cookies::session_cookie;
use crate::presentation::http::extractors::user_agent::ExtractUserAgent;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum_client_ip::ClientIp;
use axum_extra::extract::CookieJar;
use bytelime_payments_core::use_cases::auth::logout_user::{LogoutCommand, LogoutError};
use bytelime_payments_core::vo::session::session_token::SessionToken;

pub async fn logout(
    cookie_jar: CookieJar,
    State(app_state): State<AppState>,
    ClientIp(ip_address): ClientIp,
    ExtractUserAgent(user_agent): ExtractUserAgent,
) -> impl IntoResponse {
    let Some(raw_session_token) = session_cookie::get(&cookie_jar) else {
        return (StatusCode::UNAUTHORIZED, cookie_jar);
    };

    let Some(session_token) = SessionToken::parse(raw_session_token) else {
        return (StatusCode::UNAUTHORIZED, cookie_jar);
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
            (StatusCode::NO_CONTENT, cookie_jar)
        }
        Err(err) => match err {
            LogoutError::Internal(_) => {
                tracing::error!(?err, "logout failed");
                (StatusCode::INTERNAL_SERVER_ERROR, cookie_jar)
            }
            LogoutError::InvalidSession => (StatusCode::UNAUTHORIZED, cookie_jar),
        },
    }
}

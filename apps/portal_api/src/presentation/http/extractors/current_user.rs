use crate::app::AppState;
use crate::presentation::http::cookies::session_cookie;
use axum::Json;
use axum::extract::FromRequestParts;
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum_extra::extract::CookieJar;
use bytelime_payments_core::session::authenticator::{
    AuthenticatedUser, SessionAuthenticatorError,
};
use bytelime_payments_core::vo::session::session_token::SessionToken;
use serde_json::{Value, json};

#[derive(Debug, Clone)]
pub struct CurrentUser(pub AuthenticatedUser);

impl FromRequestParts<AppState> for CurrentUser {
    type Rejection = (StatusCode, Json<Value>);

    async fn from_request_parts(
        parts: &mut Parts,
        app_state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let cookie_jar = CookieJar::from_headers(&parts.headers);

        let session_token = session_cookie::get(&cookie_jar)
            .and_then(SessionToken::parse)
            .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "invalid_session"))?;

        let user = app_state
            .session_authenticator
            .authenticate(&session_token)
            .await
            .map_err(|err| match err {
                SessionAuthenticatorError::InvalidSession => {
                    error(StatusCode::UNAUTHORIZED, "invalid_session")
                }
                SessionAuthenticatorError::UserBlocked => {
                    error(StatusCode::FORBIDDEN, "account_blocked")
                }
                SessionAuthenticatorError::Internal(err) => {
                    tracing::error!(?err, "authentication failed");
                    error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
                }
            })?;

        Ok(Self(user))
    }
}

fn error(status: StatusCode, code: &str) -> (StatusCode, Json<Value>) {
    (status, Json(json!({ "error": code })))
}

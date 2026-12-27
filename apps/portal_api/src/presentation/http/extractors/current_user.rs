use crate::app::AppState;
use crate::presentation::http::cookies::session_cookie;
use axum::extract::FromRequestParts;
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum_extra::extract::CookieJar;
use bytelime_payments_core::session::authenticator::{
    AuthenticatedUser, SessionAuthenticatorError,
};
use bytelime_payments_core::vo::session::session_token::SessionToken;

#[derive(Debug, Clone)]
pub struct CurrentUser(pub AuthenticatedUser);

impl FromRequestParts<AppState> for CurrentUser {
    type Rejection = StatusCode;

    async fn from_request_parts(
        parts: &mut Parts,
        app_state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let cookie_jar = CookieJar::from_headers(&parts.headers);

        let session_token = session_cookie::get(&cookie_jar).ok_or(StatusCode::UNAUTHORIZED)?;
        let session_token = SessionToken::parse(session_token).ok_or(StatusCode::UNAUTHORIZED)?;

        let user = app_state
            .session_authenticator
            .authenticate(&session_token)
            .await
            .map_err(|err| match err {
                SessionAuthenticatorError::InvalidSession => StatusCode::UNAUTHORIZED,
                SessionAuthenticatorError::UserBlocked => StatusCode::FORBIDDEN,
                SessionAuthenticatorError::Internal(err) => {
                    tracing::error!(?err, "authentication failed");
                    StatusCode::INTERNAL_SERVER_ERROR
                }
            })?;

        Ok(Self(user))
    }
}

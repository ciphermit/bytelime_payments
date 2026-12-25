use crate::app::AppState;
use crate::presentation::http::cookies::session_cookie::SESSION_COOKIE_NAME;
use axum::extract::FromRequestParts;
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum_extra::extract::CookieJar;
use bytelime_payments_core::vo::identity::display_name::DisplayName;
use bytelime_payments_core::vo::identity::user_id::UserId;
use bytelime_payments_core::vo::identity::user_status::UserStatus;
use bytelime_payments_core::vo::session::session_token::SessionToken;
use uuid::Uuid;

#[derive(Debug)]
pub struct CurrentUser {
    id: UserId,
    display_name: DisplayName,
    status: UserStatus,
}

impl FromRequestParts<AppState> for CurrentUser {
    type Rejection = StatusCode;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let cookie_jar = CookieJar::from_headers(&parts.headers);

        let raw_session_token = cookie_jar
            .get(SESSION_COOKIE_NAME)
            .ok_or(StatusCode::UNAUTHORIZED)?
            .value();

        let session_token =
            SessionToken::parse(raw_session_token).ok_or(StatusCode::UNAUTHORIZED)?;
        let session_token_hash = session_token.hash();

        Ok(CurrentUser {
            id: UserId::new(),
            display_name: DisplayName::new("John Doe").unwrap(),
            status: UserStatus::Active,
        })
    }
}

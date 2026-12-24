use axum_extra::extract::CookieJar;
use bytelime_payments_core::entities::session::session::Session;
use crate::presentation::http::cookies::auth_cookie::AuthCookie;

const COOKIE: AuthCookie = AuthCookie {
    name: "session_id",
    max_age: Session::LIFETIME,
};

pub fn set(jar: CookieJar, token: String) -> CookieJar {
    COOKIE.set(jar, token)
}
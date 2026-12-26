use crate::presentation::http::cookies::auth_cookie::AuthCookie;
use axum_extra::extract::CookieJar;
use bytelime_payments_core::entities::session::session::Session;

pub const SESSION_COOKIE_NAME: &str = "session_id";

const COOKIE: AuthCookie = AuthCookie {
    name: SESSION_COOKIE_NAME,
    max_age: Session::LIFETIME,
};

pub fn set(jar: CookieJar, token: String) -> CookieJar {
    COOKIE.set(jar, token)
}

pub fn remove(jar: CookieJar) -> CookieJar {
    COOKIE.remove(jar)
}

pub fn get(cookie_jar: &CookieJar) -> Option<&str> {
    COOKIE.get(cookie_jar)
}

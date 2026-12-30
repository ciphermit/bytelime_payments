use crate::presentation::http::cookies::auth_cookie::AuthCookie;
use axum_extra::extract::CookieJar;
use bytelime_payments_core::entities::session::pending_authentication::PendingAuthentication;

const COOKIE: AuthCookie = AuthCookie {
    name: "pending_auth_id",
    max_age: PendingAuthentication::LIFETIME,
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

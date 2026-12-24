use axum_extra::extract::CookieJar;
use bytelime_payments_core::entities::session::pending_authentication::PendingAuthentication;
use crate::presentation::http::cookies::auth_cookie::AuthCookie;

const COOKIE: AuthCookie = AuthCookie {
    name: "pending_auth_id",
    max_age: PendingAuthentication::LIFETIME,
};

pub fn set(jar: CookieJar, token: String) -> CookieJar {
    COOKIE.set(jar, token)
}
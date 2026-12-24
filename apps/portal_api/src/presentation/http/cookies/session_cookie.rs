use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use bytelime_payments_core::entities::session::session::Session;

const SESSION_COOKIE_NAME: &str = "session_id";
const SESSION_COOKIE_PATH: &str = "/";


pub fn set(jar: CookieJar, token: String) -> CookieJar {
    jar.add(
        Cookie::build((SESSION_COOKIE_NAME, token))
            .path(SESSION_COOKIE_PATH)
            .http_only(true)
            .secure(true)
            .same_site(SameSite::Lax)
            .max_age(Session::LIFETIME),
    )
}

pub fn get(jar: &CookieJar) -> Option<&str> {
    jar.get(SESSION_COOKIE_NAME).map(|c| c.value())
}

pub fn remove(jar: CookieJar) -> CookieJar {
    jar.remove(Cookie::build(SESSION_COOKIE_NAME).path(SESSION_COOKIE_PATH))
}
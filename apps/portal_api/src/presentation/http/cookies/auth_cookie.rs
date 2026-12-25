use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use time::Duration;

pub(super) struct AuthCookie {
    pub name: &'static str,
    pub max_age: Duration,
}

impl AuthCookie {
    const PATH: &'static str = "/";

    pub fn set(&self, jar: CookieJar, token: String) -> CookieJar {
        jar.add(
            Cookie::build((self.name, token))
                .path(Self::PATH)
                .http_only(true)
                .secure(true)
                .same_site(SameSite::Lax)
                .max_age(self.max_age),
        )
    }

    pub fn _get<'a>(&self, jar: &'a CookieJar) -> Option<&'a str> {
        jar.get(self.name).map(|c| c.value())
    }

    pub fn _remove(&self, jar: CookieJar) -> CookieJar {
        jar.remove(Cookie::build(self.name).path(Self::PATH))
    }
}

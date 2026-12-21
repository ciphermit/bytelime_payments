use secrecy::{ExposeSecret, SecretString};

use crate::vo::identity::password::Password;

pub struct PasswordHash(SecretString);

impl PasswordHash {
    pub fn from_password(password: Password) -> Self {
        todo!();
    }

    pub(crate) fn from_encoded(value: String) -> Self {
        Self(SecretString::from(value))
    }

    pub(crate) fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }
}

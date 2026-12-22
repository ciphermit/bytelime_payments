use secrecy::{ExposeSecret, SecretString};

pub struct PasswordHash(SecretString);

impl PasswordHash {
    pub(crate) fn from_encoded(value: String) -> Self {
        Self(SecretString::from(value))
    }

    pub(crate) fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }
}


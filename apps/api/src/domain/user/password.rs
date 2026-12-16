use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;

const MIN_LENGTH: usize = 8;
const MAX_LENGTH: usize = 64;

#[derive(Serialize, Debug, thiserror::Error)]
pub enum PasswordError {
    #[error("Password must be at least {} characters long", MIN_LENGTH)]
    TooShort,

    #[error("Password must be no more than {} characters long", MAX_LENGTH)]
    TooLong,
}

#[derive(Debug)]
pub struct Password(SecretString);

impl Password {
    pub fn parse(value: SecretString) -> Result<Self, PasswordError> {
        let secret = value.expose_secret();

        if secret.chars().count() > MAX_LENGTH {
            return Err(PasswordError::TooLong);
        }

        if secret.chars().count() < MIN_LENGTH {
            return Err(PasswordError::TooShort);
        }

        Ok(Self(value))
    }

    pub(crate) fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }
}

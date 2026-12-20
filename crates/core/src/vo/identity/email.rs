use std::fmt::Display;

use serde::Serialize;

#[derive(Serialize, Debug, thiserror::Error)]
pub enum EmailError {
    #[error("Invalid email address")]
    InvalidFormat,
}

#[derive(Debug)]
pub struct Email(String);

impl Email {
    pub fn parse(raw: &str) -> Result<Self, EmailError> {
        raw.split_once('@').ok_or(EmailError::InvalidFormat)?;

        Ok(Email(String::from(raw)))
    }
}

impl Display for Email {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

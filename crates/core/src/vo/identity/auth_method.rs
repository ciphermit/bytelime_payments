use serde::Serialize;
use std::str::FromStr;

#[derive(Debug, thiserror::Error)]
pub enum AuthMethodError {
    #[error("Unknown authentication method: {0}")]
    UnknownMethod(String),
}

#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    Password,
}

impl AuthMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Password => "password",
        }
    }
}

impl FromStr for AuthMethod {
    type Err = AuthMethodError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "password" => Ok(Self::Password),
            _ => Err(AuthMethodError::UnknownMethod(value.to_string())),
        }
    }
}

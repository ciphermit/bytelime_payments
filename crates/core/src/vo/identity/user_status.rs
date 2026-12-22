use std::str::FromStr;

#[derive(Debug, thiserror::Error)]
pub enum UserStatusError {
    #[error("Unknown user status: {0}")]
    UnknownStatus(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserStatus {
    Active,
    Suspended,
    Blocked,
}

impl UserStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Blocked => "blocked",
        }
    }
}

impl FromStr for UserStatus {
    type Err = UserStatusError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "active" => Ok(Self::Active),
            "suspended" => Ok(Self::Suspended),
            "blocked" => Ok(Self::Blocked),
            _ => Err(UserStatusError::UnknownStatus(value.to_owned())),
        }
    }
}

impl Default for UserStatus {
    fn default() -> Self {
        Self::Active
    }
}
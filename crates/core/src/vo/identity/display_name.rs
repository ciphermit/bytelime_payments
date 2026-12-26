use std::str::FromStr;
use serde::Serialize;

const MIN_LENGTH: usize = 2;
const MAX_LENGTH: usize = 64;

#[derive(Serialize, Debug, thiserror::Error)]
pub enum DisplayNameError {
    #[error("Name must be at least {} characters long", MIN_LENGTH)]
    TooShort,

    #[error("Name must be no more than {} characters long", MAX_LENGTH)]
    TooLong,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DisplayName(String);

impl DisplayName {
    pub fn new(value: &str) -> Result<Self, DisplayNameError> {
        let value = value.trim();
        
        if value.chars().count() > MAX_LENGTH {
            return Err(DisplayNameError::TooLong);
        }

        if value.chars().count() < MIN_LENGTH {
            return Err(DisplayNameError::TooShort);
        }

        Ok(Self(value.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for DisplayName {
    type Err = DisplayNameError;
    
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}
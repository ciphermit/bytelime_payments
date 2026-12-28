use std::fmt::Display;

use serde::Serialize;

#[derive(Serialize, Debug, thiserror::Error)]
pub enum EmailError {
    #[error("Invalid email address")]
    InvalidFormat,
}

#[derive(Debug, Clone)]
pub struct Email {
    value: String,
    normalized_value: String,
}

impl Email {
    pub fn parse(raw: &str) -> Result<Self, EmailError> {
        raw.split_once('@').ok_or(EmailError::InvalidFormat)?;
        
        #[cfg(not(debug_assertions))]
        compile_error!("Incomplete email validation: not safe for production");
        
        Ok(Email {
            value: String::from(raw),
            normalized_value: String::from(raw.to_lowercase()),
        })
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    pub fn normalized_value(&self) -> &str {
        &self.normalized_value
    }
}

impl Display for Email {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.normalized_value)
    }
}

use std::str::FromStr;
use anyhow::anyhow;

#[derive(Debug, thiserror::Error)]
pub enum MfaMethodError {
    #[error("Unknow MFA method: {0}")]
    UnknownMethod(String)
}

pub enum MfaMethod {
    Totp
}

impl MfaMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            MfaMethod::Totp => "totp",
        }
    }
}

impl FromStr for MfaMethod {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "totp" => Ok(MfaMethod::Totp),
            _ => Err(anyhow!(MfaMethodError::UnknownMethod(s.to_string())))
        }
    }
}
use secrecy::SecretString;
use serde::Deserialize;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    Local,
    Staging,
    Production,
}

#[derive(Debug, Deserialize)]
pub struct AppConfig {
    pub environment: Environment,
    pub database_url: SecretString,

    #[serde(default = "default_host")]
    pub app_host: IpAddr,

    #[serde(default = "default_port")]
    pub app_port: u16,

    #[serde(default = "default_max_connections")]
    pub default_max_connections: u32,
}

fn default_host() -> IpAddr {
    IpAddr::from([127, 0, 0, 1])
}

fn default_port() -> u16 {
    4747
}

fn default_max_connections() -> u32 {
    100
}

#[derive(Debug, thiserror::Error)]
pub enum AppConfigError {
    #[error("Unexpected error occured: {0}")]
    Unexpected(String),
}

impl AppConfig {
    pub fn from_env() -> Result<Self, AppConfigError> {
        let config: Self =
            envy::from_env().map_err(|e| AppConfigError::Unexpected(e.to_string()))?;

        config.validate()?;

        Ok(config)
    }

    fn validate(&self) -> Result<(), AppConfigError> {
        Ok(())
    }
}

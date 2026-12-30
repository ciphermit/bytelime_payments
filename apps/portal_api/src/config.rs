use std::net::IpAddr;

use bytelime_payments_core::config::{ConfigError, DbConfig, Environment};
use secrecy::SecretString;
use serde::Deserialize;

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub environment: Environment,
    pub server: ServerConfig,
    pub db: DbConfig,
    pub mfa: MfaConfig
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_host")]
    pub host: IpAddr,
    #[serde(default = "default_port")]
    pub port: u16,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MfaConfig{
    pub totp_secret: String,
    pub recovery_code_key: SecretString,
}

fn default_host() -> IpAddr {
    IpAddr::from([127, 0, 0, 1])
}
fn default_port() -> u16 {
    4747
}

impl AppConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let config = Self {
            environment: Environment::from_env()?,
            server: envy::prefixed("PORTAL_API_").from_env()?,
            db: DbConfig::from_env()?,
            mfa: envy::prefixed("MFA_").from_env()?
        };
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        Ok(())
    }
}

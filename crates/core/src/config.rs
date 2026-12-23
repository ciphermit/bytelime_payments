use secrecy::SecretString;
use serde::Deserialize;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error(transparent)]
    Env(#[from] envy::Error),
    
    #[error("invalid config: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    Local,
    Staging,
    Production,
}

impl Environment {
    pub fn from_env() -> Result<Self, ConfigError> {
        #[derive(Deserialize)]
        struct Raw {
            environment: Environment,
        }
        Ok(envy::from_env::<Raw>()?.environment)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DbConfig {
    pub database_url: SecretString,

    #[serde(rename = "db_max_connections", default = "default_max")]
    pub max_connections: u32,

    #[serde(rename = "db_min_connections", default = "default_min")]
    pub min_connections: u32,
}

impl DbConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        Ok(envy::from_env()?)
    }
}

fn default_max() -> u32 {
    100
}
fn default_min() -> u32 {
    2
}

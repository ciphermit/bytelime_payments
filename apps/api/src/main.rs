use dotenvy;
use secrecy::ExposeSecret;
use sqlx::{Connection, postgres::PgPoolOptions};
use std::error::Error;
use std::time::Duration;

use crate::config::AppConfig;

mod app;
mod config;
mod db;

#[tokio::main]

async fn main() -> Result<(), Box<dyn Error>> {
    dotenvy::dotenv()?;

    let app_config = AppConfig::from_env()?;

    let pool = PgPoolOptions::new()
        .max_connections(10)
        .min_connections(2)
        .acquire_timeout(Duration::from_secs(5))
        .idle_timeout(Some(Duration::from_secs(600)))
        .max_lifetime(Some(Duration::from_secs(1800)))
        .connect(app_config.database_url.expose_secret())
        .await?;

    Ok(())
}

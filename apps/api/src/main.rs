use crate::app::App;
use crate::config::AppConfig;
use dotenvy;
use std::error::Error;
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

mod adapters;
mod app;
mod application;
mod config;
mod domain;
mod infrastructure;

#[tokio::main]

async fn main() -> Result<(), Box<dyn Error>> {
    dotenvy::dotenv()?;

    tracing_subscriber::registry()
        .with(EnvFilter::new("info"))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let app_config = AppConfig::from_env()?;
    let app = App::new(app_config).await?;
    app.run().await?;

    Ok(())
}

use crate::app::App;
use crate::config::AppConfig;
use dotenvy;
use std::error::Error;

mod app;
mod config;
mod db;
mod router;

#[tokio::main]

async fn main() -> Result<(), Box<dyn Error>> {
    dotenvy::dotenv()?;

    let app_config = AppConfig::from_env()?;
    let app = App::new(app_config).await?;
    app.run().await?;

    Ok(())
}

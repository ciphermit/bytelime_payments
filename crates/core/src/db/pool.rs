// use secrecy::ExposeSecret;
// use sqlx::{PgPool, postgres::PgPoolOptions};
// use std::time::Duration;
// use tracing::info;

// use crate::config::DbConfig;

// pub async fn create_pool(config: &DbConfig) -> Result<PgPool, sqlx::error::Error> {
//     info!("Initializing database connection");

//     let pool = PgPoolOptions::new()
//         .max_connections(config.max_connections)
//         .min_connections(config.min_connections)
//         .acquire_timeout(Duration::from_secs(5))
//         .idle_timeout(Some(Duration::from_secs(600)))
//         .max_lifetime(Some(Duration::from_secs(1800)))
//         .connect(config.postgres_url.expose_secret())
//         .await?;

//     info!("Database connection established");

//     Ok(pool)
// }

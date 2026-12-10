use dotenvy;
use sqlx::{Connection, Row};
use std::env;
use std::error::Error;

mod config;

#[tokio::main]

async fn main() -> Result<(), Box<dyn Error>> {
    dotenvy::dotenv()?;
    let url = "";
    let mut conn = sqlx::postgres::PgConnection::connect(url).await?;
    println!("Hello, world!");

    Ok(())
}

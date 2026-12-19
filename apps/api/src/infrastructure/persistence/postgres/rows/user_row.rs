use sqlx::FromRow;
use uuid::Uuid;

#[derive(Debug, FromRow)]
pub struct UserRow {
    pub id: Uuid,
    pub display_name: String,
    pub password_hash: String,
    pub status: String,
}

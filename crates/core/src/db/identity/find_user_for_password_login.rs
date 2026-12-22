
use sqlx::PgExecutor;
use uuid::Uuid;
use crate::vo::identity::{ email::Email, password_hash::PasswordHash};
use crate::vo::identity::user_id::UserId;
use crate::vo::identity::user_status::{UserStatus, UserStatusError};

pub struct PasswordLoginData {
    pub user_id: UserId,
    pub password_hash: PasswordHash,
    pub user_status: UserStatus,
}

pub struct PasswordLoginRow {
    pub user_id: Uuid,
    pub password_hash: String,
    pub user_status: String,
}

impl TryFrom<PasswordLoginRow> for PasswordLoginData {
    type Error = UserStatusError;

    fn try_from(row: PasswordLoginRow) -> Result<Self, Self::Error> {
        Ok(Self {
            user_id: row.user_id.into(),
            password_hash: PasswordHash::from_encoded(row.password_hash),
            user_status: row.user_status.parse()?,
        })
    }
}
pub async fn find_user_for_password_login(ex: impl PgExecutor<'_>, email: &Email) -> anyhow::Result<Option<PasswordLoginData>>{
    let row = sqlx::query_as!(PasswordLoginRow, r#"
        SELECT
            u.id as user_id,
            u.status as user_status,
            pw.password_hash as password_hash
        FROM users u
        JOIN user_emails eu ON eu.user_id = u.id
        JOIN password_credentials pw ON pw.user_id = u.id
        WHERE eu.normalized_email = $1
    "#, email.normalized_value()).fetch_optional(ex).await?;

    Ok(row.map(PasswordLoginData::try_from).transpose()?)
}


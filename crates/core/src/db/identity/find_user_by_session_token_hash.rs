use crate::vo::identity::display_name::DisplayName;
use crate::vo::identity::email::Email;
use crate::vo::identity::user_id::UserId;
use crate::vo::identity::user_status::UserStatus;
use crate::vo::session::session_id::SessionId;
use crate::vo::session::session_token::SessionTokenHash;
use anyhow::Context;
use sqlx::PgExecutor;
use uuid::Uuid;

struct Row {
    user_id: Uuid,
    user_status: String,
    user_display_name: String,
    user_email: String,
    session_id: Uuid,
}

pub(crate) struct Output {
    pub user_id: UserId,
    pub user_status: UserStatus,
    pub user_display_name: DisplayName,
    pub user_email: Email,
    pub session_id: SessionId,
}

pub(crate) async fn find_user_by_session_token_hash(
    ex: impl PgExecutor<'_>,
    session_token_hash: &SessionTokenHash,
) -> Result<Option<Output>, anyhow::Error> {
    let row = sqlx::query_as!(
        Row,
        r#"SELECT
            u.id as user_id,
            u.status as user_status,
            u.display_name as user_display_name,
            -- Primary email, or the oldest one if no primary email is set yet.
            (
                SELECT ue.email
                FROM user_emails as ue
                WHERE ue.user_id = u.id
                ORDER BY ue.is_primary DESC, ue.created_at
                LIMIT 1
            ) as "user_email!",
            us.id as session_id
        FROM
            users as u
        INNER JOIN
                user_sessions as us on us.user_id = u.id
        WHERE us.token_hash = $1
        AND us.revoked_at IS NULL
        AND us.expires_at > NOW()
        "#,
        session_token_hash.as_bytes()
    )
    .fetch_optional(ex)
    .await?;

    row.map(Output::try_from).transpose()
}

impl TryFrom<Row> for Output {
    type Error = anyhow::Error;

    fn try_from(row: Row) -> Result<Self, Self::Error> {
        Ok(Self {
            user_id: UserId::from(row.user_id),
            user_status: row.user_status.parse::<UserStatus>()?,
            user_display_name: row.user_display_name.parse::<DisplayName>()?,
            user_email: Email::parse(&row.user_email)
                .context("invalid email stored in database")?,
            session_id: SessionId::from(row.session_id),
        })
    }
}

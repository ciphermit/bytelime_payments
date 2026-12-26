use crate::security::security_event::SecurityEvent;
use crate::vo::identity::user_agent::UserAgent;
use crate::vo::identity::user_id::UserId;
use sqlx::PgExecutor;
use sqlx::types::ipnetwork::IpNetwork;
use std::net::IpAddr;

pub(crate) async fn create_security_event(
    ex: impl PgExecutor<'_>,
    user_id: Option<UserId>,
    ip_address: IpAddr,
    user_agent: &UserAgent,
    event: &SecurityEvent,
) -> Result<(), anyhow::Error> {
    sqlx::query!(
        r#"
        INSERT INTO auth_security_events (user_id, ip_address, user_agent, event_type, metadata) VALUES ( $1, $2, $3, $4, $5 );
        "#,
        user_id.map(|id| id.as_uuid()),
        IpNetwork::from(ip_address),
        user_agent.as_str(),
        event.event_type(),
        event.metadata()
    )
    .execute(ex)
    .await?;

    Ok(())
}

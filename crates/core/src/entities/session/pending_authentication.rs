use crate::vo::identity::auth_method::AuthMethod;
use crate::vo::identity::mfa_method::MfaMethod;
use crate::vo::identity::user_agent::UserAgent;
use crate::vo::identity::user_id::UserId;
use crate::vo::session::pending_authentication_id::PendingAuthenticationId;
use crate::vo::session::pending_authentication_token_hash::PendingAuthenticationTokenHash;
use std::net::IpAddr;
use time::OffsetDateTime;

pub struct PendingAuthentication {
    id: PendingAuthenticationId,
    user_id: UserId,
    primary_auth_method: AuthMethod,
    ip_address: IpAddr,
    user_agent: UserAgent,
    expires_at: OffsetDateTime,
    consumed_at: Option<OffsetDateTime>,
    allowed_mfa_methods: Vec<MfaMethod>,
    attempts: u8,
    revoked_at: Option<OffsetDateTime>,
    token_hash: PendingAuthenticationTokenHash,
}

impl PendingAuthentication {
    const MAX_ATTEMPTS: u8 = 5;

    pub fn new(
        id: PendingAuthenticationId,
        user_id: UserId,
        primary_auth_method: AuthMethod,
        ip_address: IpAddr,
        user_agent: UserAgent,
        expires_at: OffsetDateTime,
        allowed_mfa_methods: Vec<MfaMethod>,
        token_hash: PendingAuthenticationTokenHash,
    ) -> Self {
        Self {
            id,
            user_id,
            primary_auth_method,
            ip_address,
            user_agent,
            expires_at,
            consumed_at: None,
            revoked_at: None,
            allowed_mfa_methods,
            attempts: 0,
            token_hash,
        }
    }
}

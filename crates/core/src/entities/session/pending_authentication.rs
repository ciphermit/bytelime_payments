use crate::vo::identity::auth_method::AuthMethod;
use crate::vo::identity::mfa_method::MfaMethod;
use crate::vo::identity::user_agent::UserAgent;
use crate::vo::identity::user_id::UserId;
use crate::vo::session::pending_authentication_id::PendingAuthenticationId;
use std::net::IpAddr;
use time::{Duration, OffsetDateTime};
use crate::vo::session::pending_authentication_token::PendingAuthenticationTokenHash;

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

pub(crate) struct NewPendingAuthentication {
    pub id: PendingAuthenticationId,
    pub user_id: UserId,
    pub primary_auth_method: AuthMethod,
    pub ip_address: IpAddr,
    pub user_agent: UserAgent,
    pub expires_at: OffsetDateTime,
    pub allowed_mfa_methods: Vec<MfaMethod>,
    pub token_hash: PendingAuthenticationTokenHash,
}

impl PendingAuthentication {
    const MAX_ATTEMPTS: u8 = 5;
    pub const LIFETIME: Duration = Duration::minutes(10);
    
    pub(crate) fn new(params: NewPendingAuthentication) -> Self {
        Self {
            attempts: 0,
            consumed_at: None,
            revoked_at: None,
            id: params.id,
            user_id: params.user_id,
            primary_auth_method: params.primary_auth_method,
            ip_address: params.ip_address,
            user_agent: params.user_agent,
            expires_at: params.expires_at,
            allowed_mfa_methods: params.allowed_mfa_methods,
            token_hash: params.token_hash,
        }
    }
    
    pub(crate) fn id(&self) -> PendingAuthenticationId {
        self.id
    }
    
    pub(crate) fn attempts(&self) -> u8 {
        self.attempts
    }
    
    pub(crate) fn consumed_at(&self) -> Option<OffsetDateTime> {
        self.consumed_at
    }
    
    pub(crate) fn revoked_at(&self) -> Option<OffsetDateTime> {
        self.revoked_at
    }
    
    pub(crate) fn user_id(&self) -> UserId {
        self.user_id
    }
    
    pub(crate) fn primary_auth_method(&self) -> AuthMethod {
        self.primary_auth_method
    }
    
    pub(crate) fn ip_address(&self) -> IpAddr {
        self.ip_address
    }
    
    pub(crate) fn user_agent(&self) -> &UserAgent {
        &self.user_agent
    }
    
    pub(crate) fn expires_at(&self) -> OffsetDateTime {
        self.expires_at
    }
    
    pub(crate) fn allowed_mfa_methods(&self) -> &[MfaMethod] {
        &self.allowed_mfa_methods
    }
    
    pub(crate) fn token_hash(&self) -> &PendingAuthenticationTokenHash {
        &self.token_hash
    }
}

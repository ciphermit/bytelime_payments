use std::net::IpAddr;
use time::{Duration, OffsetDateTime};

use crate::vo::identity::auth_method::AuthMethod;
use crate::vo::identity::mfa_method::MfaMethod;
use crate::vo::identity::user_agent::UserAgent;
use crate::vo::identity::user_id::UserId;
use crate::vo::session::session_id::SessionId;
use crate::vo::session::session_token_hash::SessionTokenHash;

pub struct CompletedMfa {
    method: MfaMethod,
    verified_at: OffsetDateTime,
}

impl CompletedMfa {
    pub fn new(method: MfaMethod, verified_at: OffsetDateTime) -> Self {
        Self {
            method,
            verified_at,
        }
    }

    pub fn method(&self) -> &MfaMethod {
        &self.method
    }

    pub fn verified_at(&self) -> OffsetDateTime {
        self.verified_at
    }
}

pub struct Session {
    id: SessionId,
    user_id: UserId,
    token_hash: SessionTokenHash,
    ip_address: IpAddr,
    user_agent: UserAgent,
    expires_at: OffsetDateTime,
    authenticated_at: OffsetDateTime,
    primary_auth_method: AuthMethod,
    mfa: Option<CompletedMfa>,
    revoked_at: Option<OffsetDateTime>,
}

impl Session {
    pub const LIFETIME: Duration = Duration::days(14);

    pub fn new(
        id: SessionId,
        user_id: UserId,
        token_hash: SessionTokenHash,
        ip_address: IpAddr,
        user_agent: UserAgent,
        expires_at: OffsetDateTime,
        authenticated_at: OffsetDateTime,
        primary_auth_method: AuthMethod,
        mfa: Option<CompletedMfa>,
    ) -> Self {
        Self {
            id,
            user_id,
            token_hash,
            ip_address,
            user_agent,
            expires_at,
            authenticated_at,
            primary_auth_method,
            mfa,
            revoked_at: None,
        }
    }

    pub fn id(&self) -> &SessionId {
        &self.id
    }

    pub fn user_id(&self) -> &UserId {
        &self.user_id
    }

    pub fn token_hash(&self) -> &SessionTokenHash {
        &self.token_hash
    }

    pub fn ip_address(&self) -> &IpAddr {
        &self.ip_address
    }

    pub fn user_agent(&self) -> &UserAgent {
        &self.user_agent
    }

    pub fn expires_at(&self) -> OffsetDateTime {
        self.expires_at
    }

    pub fn authenticated_at(&self) -> &OffsetDateTime {
        &self.authenticated_at
    }

    pub fn primary_auth_method(&self) -> &AuthMethod {
        &self.primary_auth_method
    }

    pub fn mfa(&self) -> Option<&CompletedMfa> {
        self.mfa.as_ref()
    }

    pub fn revoked_at(&self) -> Option<&OffsetDateTime> {
        self.revoked_at.as_ref()
    }
}

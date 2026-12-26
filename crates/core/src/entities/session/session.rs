use crate::vo::identity::auth_method::AuthMethod;
use crate::vo::identity::mfa_method::MfaMethod;
use crate::vo::identity::user_agent::UserAgent;
use crate::vo::identity::user_id::UserId;
use crate::vo::session::session_id::SessionId;
use crate::vo::session::session_token::SessionTokenHash;
use std::net::IpAddr;
use time::{Duration, OffsetDateTime};

pub(crate) struct CompletedMfa {
    method: MfaMethod,
    verified_at: OffsetDateTime,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum SessionError {
    #[error("Session has expired")]
    Expired,

    #[error("Session is already revoked")]
    AlreadyRevoked,

    #[error("Inconsistent session state MFA state for session {0}")]
    InconsistentMfa(String),
}

impl CompletedMfa {
    pub(crate) fn new(method: MfaMethod, verified_at: OffsetDateTime) -> Self {
        Self {
            method,
            verified_at,
        }
    }

    pub(crate) fn method(&self) -> MfaMethod {
        self.method
    }

    pub(crate) fn verified_at(&self) -> OffsetDateTime {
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

pub(crate) struct NewSession {
    pub id: SessionId,
    pub user_id: UserId,
    pub token_hash: SessionTokenHash,
    pub ip_address: IpAddr,
    pub user_agent: UserAgent,
    pub expires_at: OffsetDateTime,
    pub authenticated_at: OffsetDateTime,
    pub primary_auth_method: AuthMethod,
    pub mfa: Option<CompletedMfa>,
}

pub(crate) struct SessionSnapshot {
    pub id: SessionId,
    pub user_id: UserId,
    pub token_hash: SessionTokenHash,
    pub ip_address: IpAddr,
    pub user_agent: UserAgent,
    pub expires_at: OffsetDateTime,
    pub authenticated_at: OffsetDateTime,
    pub primary_auth_method: AuthMethod,
    pub mfa: Option<CompletedMfa>,
    pub revoked_at: Option<OffsetDateTime>,
}

impl Session {
    pub const LIFETIME: Duration = Duration::days(14);

    pub(crate) fn new(params: NewSession) -> Self {
        Self {
            id: params.id,
            user_id: params.user_id,
            token_hash: params.token_hash,
            ip_address: params.ip_address,
            user_agent: params.user_agent,
            expires_at: params.expires_at,
            authenticated_at: params.authenticated_at,
            primary_auth_method: params.primary_auth_method,
            mfa: params.mfa,
            revoked_at: None,
        }
    }

    pub(crate) fn id(&self) -> SessionId {
        self.id
    }

    pub(crate) fn user_id(&self) -> UserId {
        self.user_id
    }

    pub(crate) fn token_hash(&self) -> &SessionTokenHash {
        &self.token_hash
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

    pub(crate) fn authenticated_at(&self) -> OffsetDateTime {
        self.authenticated_at
    }

    pub(crate) fn primary_auth_method(&self) -> AuthMethod {
        self.primary_auth_method
    }

    pub(crate) fn mfa(&self) -> Option<&CompletedMfa> {
        self.mfa.as_ref()
    }

    pub(crate) fn revoked_at(&self) -> Option<OffsetDateTime> {
        self.revoked_at
    }

    pub(crate) fn revoke(&mut self) -> Result<(), SessionError> {
        let now = OffsetDateTime::now_utc();

        let is_expired = self.expires_at() <= now;
        if is_expired {
            return Err(SessionError::Expired);
        }

        let is_revoked = self.revoked_at.is_some();
        if is_revoked {
            return Err(SessionError::AlreadyRevoked);
        }

        self.revoked_at = Some(now);

        Ok(())
    }

    pub(crate) fn restore(snapshot: SessionSnapshot) -> Self {
        Self {
            id: snapshot.id,
            user_id: snapshot.user_id,
            token_hash: snapshot.token_hash,
            ip_address: snapshot.ip_address,
            user_agent: snapshot.user_agent,
            expires_at: snapshot.expires_at,
            authenticated_at: snapshot.authenticated_at,
            primary_auth_method: snapshot.primary_auth_method,
            mfa: snapshot.mfa,
            revoked_at: snapshot.revoked_at,
        }
    }
}

use crate::vo::identity::authenticator_id::AuthenticatorId;
use crate::vo::identity::mfa_method::MfaMethod;
use crate::vo::identity::user_id::UserId;
use time::OffsetDateTime;

pub struct UserAuthenticator {
    id: AuthenticatorId,
    user_id: UserId,
    kind: MfaMethod,
    confirmed_at: Option<OffsetDateTime>,
    revoked_at: Option<OffsetDateTime>,
}

pub struct NewUserAuthenticator {
    pub id: AuthenticatorId,
    pub user_id: UserId,
    pub kind: MfaMethod,
}

pub struct UserAuthenticatorSnapshot {
    pub id: AuthenticatorId,
    pub user_id: UserId,
    pub kind: MfaMethod,
    pub confirmed_at: Option<OffsetDateTime>,
    pub revoked_at: Option<OffsetDateTime>,
}

impl UserAuthenticator {
    pub fn new(params: NewUserAuthenticator) -> Self {
        Self {
            id: params.id,
            kind: params.kind,
            user_id: params.user_id,
            revoked_at: None,
            confirmed_at: None,
        }
    }

    pub fn id(&self) -> AuthenticatorId {
        self.id
    }

    pub fn kind(&self) -> MfaMethod {
        self.kind
    }

    pub fn user_id(&self) -> UserId {
        self.user_id
    }
    
    pub fn confirmed_at(&self) -> Option<OffsetDateTime> {
        self.confirmed_at
    }
    
    pub fn restore(snapshot: &UserAuthenticatorSnapshot) -> Self {
        Self {
            id: snapshot.id,
            kind: snapshot.kind,
            user_id: snapshot.user_id,
            revoked_at: snapshot.revoked_at,
            confirmed_at: snapshot.confirmed_at,
        }
    }

    pub fn confirm(&mut self, timestamp: OffsetDateTime) {
        self.confirmed_at = Some(timestamp);
    }
}

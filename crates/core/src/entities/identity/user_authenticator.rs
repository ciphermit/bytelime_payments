use time::OffsetDateTime;
use crate::vo::identity::authenticator_id::AuthenticatorId;
use crate::vo::identity::mfa_method::MfaMethod;
use crate::vo::identity::user_id::UserId;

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
    
    
    
}
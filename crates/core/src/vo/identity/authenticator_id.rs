use crate::vo::identity::user_id::UserId;
use std::fmt::Display;
use uuid::Uuid;

#[derive(Copy)]
pub struct AuthenticatorId(Uuid);

impl AuthenticatorId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    pub fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl From<Uuid> for AuthenticatorId {
    fn from(value: Uuid) -> Self {
        Self(value)
    }
}

impl Display for AuthenticatorId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

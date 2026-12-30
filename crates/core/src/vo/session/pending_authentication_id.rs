use serde::Serialize;
use std::fmt::Display;
use uuid::Uuid;

#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PendingAuthenticationId(Uuid);

impl PendingAuthenticationId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    pub fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl Display for PendingAuthenticationId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<Uuid> for PendingAuthenticationId {
    fn from(value: Uuid) -> Self {
        Self(value)
    }
}
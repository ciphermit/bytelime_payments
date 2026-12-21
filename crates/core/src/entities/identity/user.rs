use crate::vo::identity::{
    display_name::DisplayName, password_hash::PasswordHash, user_id::UserId,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserStatus {
    Active,
    Suspended,
    Blocked,
}

impl UserStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Blocked => "blocked",
        }
    }
}

impl Default for UserStatus {
    fn default() -> Self {
        Self::Active
    }
}

pub struct User {
    id: UserId,
    display_name: DisplayName,
    password_hash: PasswordHash,
    status: UserStatus,
}

impl User {
    pub fn new(
        id: UserId,
        display_name: DisplayName,
        password_hash: PasswordHash,
        status: UserStatus,
    ) -> Self {
        Self {
            id,
            display_name,
            password_hash,
            status,
        }
    }

    pub fn suspend(&self) {}

    pub fn id(&self) -> &UserId {
        &self.id
    }

    pub fn display_name(&self) -> &DisplayName {
        &self.display_name
    }

    pub fn password_hash(&self) -> &PasswordHash {
        &self.password_hash
    }

    pub fn status(&self) -> &UserStatus {
        &self.status
    }
}

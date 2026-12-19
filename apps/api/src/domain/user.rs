pub mod display_name;
pub mod email;
pub mod password;
pub mod password_hash;
pub mod user_id;

use crate::domain::user::{
    display_name::DisplayName, password_hash::PasswordHash, user_id::UserId,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserStatus {
    Active,
    Suspended,
    Blocked,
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

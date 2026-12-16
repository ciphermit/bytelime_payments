use async_trait::async_trait;

use crate::{
    application::ports::password_hasher::{PasswordHasher, PasswordHasherError},
    domain::user::{password::Password, password_hash::PasswordHash},
};

pub struct Argon2PasswordHasher;

#[async_trait]
impl PasswordHasher for Argon2PasswordHasher {
    async fn hash(&self, _password: Password) -> Result<PasswordHash, PasswordHasherError> {
        // TODO: real argon2 hashing
        Ok(PasswordHash::from_encoded("fake-hash".to_string()))
    }
}

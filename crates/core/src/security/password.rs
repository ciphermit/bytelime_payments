use argon2::{Argon2, password_hash::{
    PasswordHasher as Argon2PasswordHasher,
    PasswordVerifier as Argon2PasswordVerifier,
    Error as Argon2Error
},};
use secrecy::{ExposeSecret, SecretString};
use crate::vo::identity::password::Password;
use crate::vo::identity::password_hash::PasswordHash;

#[derive(Debug, thiserror::Error)]
pub enum PasswordHashingError {
    #[error("PasswordH hashing failed")]
    HashingFailed,

    #[error("Password verification failed")]
    VerificationFailed
}
pub struct PasswordHasher {}

impl PasswordHasher {
    pub async fn hash(password: &Password) -> Result<PasswordHash, PasswordHashingError> {
        let password = SecretString::from(
            password.expose_secret().to_owned()
        );

        tokio::task::spawn_blocking(move|| {
            let encoded_hash =
                Argon2::default()
                    .hash_password(password.expose_secret()
                        .as_bytes())
                        .map_err(|_| PasswordHashingError::HashingFailed)?.to_string();

            Ok(PasswordHash::from_encoded(encoded_hash))


        }).await.map_err(|_| PasswordHashingError::HashingFailed)?
    }
    pub async fn verify(password: &Password, password_hash: &PasswordHash) -> Result<bool, PasswordHashingError> {
        let password = SecretString::from(
            password.expose_secret().to_owned()
        );

        let password_hash = SecretString::from(
            password_hash.expose_secret().to_owned()
        );

        tokio::task::spawn_blocking(move|| {
            match Argon2::default().verify_password(
                password.expose_secret().as_bytes(),
                password_hash.expose_secret()
            ) {
                Ok(_) => Ok(true),
                Err(Argon2Error::PasswordInvalid) => Ok(false),
                Err(_) => Err(PasswordHashingError::VerificationFailed)
            }
        }).await.map_err(|_| PasswordHashingError::VerificationFailed)?
    }
}
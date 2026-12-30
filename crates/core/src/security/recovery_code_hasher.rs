use crate::vo::identity::recovery_code::{RecoveryCode, RecoveryCodeHash};
use crate::vo::identity::user_id::UserId;
use hmac::{Hmac, KeyInit, Mac};
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;

const KEY_LEN: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum RecoveryCodeHasherError {
    #[error("Recovery code key must be 32 bytes encoded as hex")]
    InvalidKey,
}

#[derive(Clone)]
pub struct RecoveryCodeHasher {
    mac: Hmac<Sha256>,
}

impl RecoveryCodeHasher {
    pub fn new(key: &SecretString) -> Result<Self, RecoveryCodeHasherError> {
        let mut bytes = [0u8; KEY_LEN];
        hex::decode_to_slice(key.expose_secret(), &mut bytes)
            .map_err(|_| RecoveryCodeHasherError::InvalidKey)?;

        let mac = Hmac::new_from_slice(&bytes).map_err(|_| RecoveryCodeHasherError::InvalidKey)?;

        Ok(Self { mac })
    }

    /// The user id is part of the input, so equal codes of different users
    /// produce different hashes.
    pub(crate) fn hash(&self, code: &RecoveryCode, user_id: UserId) -> RecoveryCodeHash {
        let mut mac = self.mac.clone();
        mac.update(user_id.as_uuid().as_bytes());
        mac.update(code.as_bytes());

        RecoveryCodeHash::from_bytes(mac.finalize().into_bytes().into())
    }
}

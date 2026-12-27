use crate::vo::identity::authenticator_id::AuthenticatorId;
use crate::vo::identity::totp_encryption_key_version::TotpEncryptionKeyVersion;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;

const NONCE_LEN: usize = 24;

#[derive(Debug, thiserror::Error)]
pub enum SecretCipherError {
    #[error("Encryption key must be 32 bytes encoded as hex")]
    InvalidKey,

    #[error("Failed to encrypt secret")]
    Encryption,

    #[error("Failed to decrypt secret")]
    Decryption,
}

pub(crate) struct EncryptedSecret {
    pub bytes: Vec<u8>,
    pub key_version: TotpEncryptionKeyVersion,
}

#[derive(Clone)]
pub struct SecretCipher {
    v1: XChaCha20Poly1305,
}

impl SecretCipher {
    pub fn new(key: &SecretString) -> Result<Self, SecretCipherError> {
        let key = hex::decode(key.expose_secret()).map_err(|_| SecretCipherError::InvalidKey)?;

        let v1 = XChaCha20Poly1305::new_from_slice(key.as_slice())
            .map_err(|_| SecretCipherError::InvalidKey)?;

        Ok(Self { v1 })
    }

    pub(crate) fn encrypt(
        &self,
        secret: &[u8],
        owner_id: &AuthenticatorId,
    ) -> Result<EncryptedSecret, SecretCipherError> {
        let key_version = TotpEncryptionKeyVersion::CURRENT;
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| SecretCipherError::Encryption)?;

        let owner_id = owner_id.as_uuid();
        let payload = Payload {
            msg: secret,
            aad: owner_id.as_bytes(),
        };

        let ciphertext = self
            .cipher(&key_version)
            .encrypt(&XNonce::from(nonce), payload)
            .map_err(|_| SecretCipherError::Encryption)?;

        Ok(EncryptedSecret {
            key_version,
            bytes: [nonce.as_slice(), ciphertext.as_slice()].concat(),
        })
    }

    pub(crate) fn decrypt(
        &self,
        encrypted: &EncryptedSecret,
        owner_id: &AuthenticatorId,
    ) -> Result<Vec<u8>, SecretCipherError> {
        let (nonce, ciphertext) = encrypted
            .bytes
            .split_first_chunk::<NONCE_LEN>()
            .ok_or(SecretCipherError::Decryption)?;
        let owner_id = owner_id.as_uuid();
        let payload = Payload {
            msg: ciphertext,
            aad: owner_id.as_bytes(),
        };

        self.cipher(&encrypted.key_version)
            .decrypt(&XNonce::from(*nonce), payload)
            .map_err(|_| SecretCipherError::Decryption)
    }

    fn cipher(&self, version: &TotpEncryptionKeyVersion) -> &XChaCha20Poly1305 {
        match version {
            TotpEncryptionKeyVersion::V1 => &self.v1,
        }
    }
}

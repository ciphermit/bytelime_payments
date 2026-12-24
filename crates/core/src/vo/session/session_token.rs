use secrecy::{ExposeSecret, SecretBox};
use crate::vo::session::session_token_hash::SessionTokenHash;
use sha2::{Digest, Sha256};

const LEN_IN_BYTES: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum SessionTokenError {
    #[error("Failed to generate session token")]
    GenerationFailed (#[from] getrandom::Error)
}

#[derive(Debug)]
pub struct SessionToken(SecretBox<[u8; LEN_IN_BYTES]>);

impl SessionToken {
    pub fn generate() -> Result<Self, SessionTokenError> {
        let mut bytes = Box::new([0; LEN_IN_BYTES]);

        let _ = getrandom::fill(bytes.as_mut_slice())?;

        Ok(Self (SecretBox::new(bytes)))
    }

    pub fn encode(&self) -> String {
        hex::encode(&self.0.expose_secret())
    }

    pub fn parse(value: &str) -> Option<Self> {
        let mut bytes = [0u8; 16];

        hex::decode_to_slice(value, &mut bytes).ok()?;

        Some(Self::from_bytes(bytes))
    }

    fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(SecretBox::new(Box::new(bytes)))
    }

    pub fn hash(&self) -> SessionTokenHash {
        SessionTokenHash::from_bytes(Sha256::digest(self.0.expose_secret()).into())
    }
}
use secrecy::{ExposeSecret, SecretBox, SecretString};
use sha2::{Digest, Sha256};
use std::marker::PhantomData;

#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    #[error("Failed to generate token")]
    GenerationFailed(#[from] getrandom::Error),
}

const LEN_IN_BYTES: usize = 16;
pub(crate) const HASH_LEN: usize = 32;

#[derive(Debug)]
pub struct Token<K> {
    secret: SecretBox<[u8; LEN_IN_BYTES]>,
    _kind: PhantomData<K>,
}

impl<K> Token<K> {
    pub(crate) fn generate() -> Result<Self, TokenError> {
        let mut bytes = Box::new([0; LEN_IN_BYTES]);
        getrandom::fill(bytes.as_mut_slice())?;
        Ok(Self::from_boxed(bytes))
    }

    pub fn parse(s: &str) -> Option<Self> {
        let mut bytes = Box::new([0u8; LEN_IN_BYTES]);
        hex::decode_to_slice(s, bytes.as_mut_slice()).ok()?;
        Some(Self::from_boxed(bytes))
    }

    pub fn encode(&self) -> SecretString {
        SecretString::from(hex::encode(self.secret.expose_secret()))
    }

    pub fn hash(&self) -> TokenHash<K> {
        TokenHash::from_bytes(Sha256::digest(self.secret.expose_secret()).into())
    }

    fn from_boxed(bytes: Box<[u8; LEN_IN_BYTES]>) -> Self {
        Self {
            secret: SecretBox::new(bytes),
            _kind: PhantomData,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenHash<K> {
    bytes: [u8; HASH_LEN],
    _kind: PhantomData<K>,
}

impl<K> TokenHash<K> {
    pub(crate) fn from_bytes(bytes: [u8; HASH_LEN]) -> Self {
        Self {
            bytes,
            _kind: PhantomData,
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8; HASH_LEN] {
        &self.bytes
    }
}

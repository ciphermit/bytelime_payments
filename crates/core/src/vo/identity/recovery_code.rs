use secrecy::{ExposeSecret, SecretBox, SecretString};

const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
const CODE_LEN: usize = 8;
const GROUP_LEN: usize = 4;
const HASH_LEN: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum RecoveryCodeError {
    #[error("Failed to generate recovery code")]
    GenerationFailed(#[from] getrandom::Error),
}

#[derive(Debug)]
pub struct RecoveryCode(SecretBox<[u8; CODE_LEN]>);

impl RecoveryCode {
    pub const DEFAULT_COUNT: usize = 10;

    pub(crate) fn generate_set() -> Result<Vec<Self>, RecoveryCodeError> {
        let mut codes: Vec<Self> = Vec::with_capacity(Self::DEFAULT_COUNT);

        while codes.len() < Self::DEFAULT_COUNT {
            let code = Self::generate()?;
            if !codes
                .iter()
                .any(|existing| existing.as_bytes() == code.as_bytes())
            {
                codes.push(code);
            }
        }

        Ok(codes)
    }

    pub fn encode(&self) -> SecretString {
        let mut encoded = String::with_capacity(CODE_LEN + CODE_LEN / GROUP_LEN);

        for (index, symbol) in self.as_bytes().iter().enumerate() {
            if index > 0 && index % GROUP_LEN == 0 {
                encoded.push('-');
            }
            encoded.push(char::from(*symbol));
        }

        SecretString::from(encoded)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; CODE_LEN] {
        self.0.expose_secret()
    }

    fn generate() -> Result<Self, RecoveryCodeError> {
        let mut symbols = Box::new([0u8; CODE_LEN]);
        getrandom::fill(symbols.as_mut_slice())?;

        for symbol in symbols.iter_mut() {
            *symbol = ALPHABET[usize::from(*symbol) % ALPHABET.len()];
        }

        Ok(Self(SecretBox::new(symbols)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryCodeHash([u8; HASH_LEN]);

impl RecoveryCodeHash {
    pub(crate) fn from_bytes(bytes: [u8; HASH_LEN]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; HASH_LEN] {
        &self.0
    }
}

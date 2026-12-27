#[derive(Debug, thiserror::Error)]
#[error("Unknown encryption key version: {0}")]
pub struct UnknownKeyVersion(i16);

pub enum TotpEncryptionKeyVersion {
    V1,
}

impl TotpEncryptionKeyVersion {
    pub(crate) const CURRENT: Self = Self::V1;

    pub(crate) fn as_i16(&self) -> i16 {
        match self {
            Self::V1 => 1,
        }
    }
}

impl TryFrom<i16> for TotpEncryptionKeyVersion {
    type Error = UnknownKeyVersion;

    fn try_from(value: i16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::V1),
            _ => Err(UnknownKeyVersion(value)),
        }
    }
}

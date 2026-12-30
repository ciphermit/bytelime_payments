use crate::vo::identity::email::Email;
use crate::vo::identity::totp_algorithm::TotpAlgorithm;
use secrecy::SecretString;
use time::{Duration, OffsetDateTime};
use totp_rs::{Builder, Secret};

const ISSUER: &str = "Bytelime";

#[derive(Debug, thiserror::Error)]
pub enum TotpError {
    #[error("Invalid TOTP configuration")]
    InvalidConfiguration,

    #[error("Failed to build provisioning URI")]
    ProvisioningUri,

    #[error("Invalid time")]
    InvalidTime,
}

pub(crate) struct TotpSecret(Secret);

impl TotpSecret {
    pub(crate) const ALGORITHM: TotpAlgorithm = TotpAlgorithm::Sha1;
    pub(crate) const DIGITS: u8 = 6;
    pub(crate) const PERIOD_SECONDS: u8 = 30;
    pub(crate) const CONFIRMATION_LIFETIME: Duration = Duration::minutes(10);

    pub(crate) fn generate() -> Self {
        Self(Secret::generate())
    }

    pub(crate) fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(Secret::new(bytes.into_boxed_slice()))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub(crate) fn to_base32(&self) -> SecretString {
        SecretString::from(self.0.to_base32())
    }

    pub(crate) fn provisioning_uri(&self, email: &Email) -> Result<SecretString, TotpError> {
        self.builder()
            .with_account_name(email.value())
            .build()
            .map_err(|_| TotpError::InvalidConfiguration)?
            .to_url()
            .map(SecretString::from)
            .map_err(|_| TotpError::ProvisioningUri)
    }

    pub(crate) fn matching_counter(
        &self,
        code: &str,
        now: OffsetDateTime,
        last_accepted_counter: Option<i64>,
    ) -> Result<Option<i64>, TotpError> {
        let unix_time = u64::try_from(now.unix_timestamp()).map_err(|_| TotpError::InvalidTime)?;

        let totp = self
            .builder()
            .build()
            .map_err(|_| TotpError::InvalidConfiguration)?;

        let counter = totp
            .check(code, unix_time)
            .map(i64::try_from)
            .transpose()
            .map_err(|_| TotpError::InvalidTime)?;

        Ok(counter.filter(|counter| last_accepted_counter.is_none_or(|last| *counter > last)))
    }

    fn builder(&self) -> Builder {
        Builder::new()
            .with_algorithm(Self::ALGORITHM.into())
            .with_digits(Self::DIGITS)
            .with_step_duration(u64::from(Self::PERIOD_SECONDS))
            .with_secret(self.0.clone())
            .with_issuer(Some(ISSUER))
    }
}

impl From<TotpAlgorithm> for totp_rs::Algorithm {
    fn from(algorithm: TotpAlgorithm) -> Self {
        match algorithm {
            TotpAlgorithm::Sha1 => Self::SHA1,
        }
    }
}

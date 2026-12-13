#[derive(Debug, thiserror::Error)]
pub enum EmailError {
    #[error("Invalid email address")]
    InvalidFormat,
}

pub struct Email(String);

impl Email {
    pub fn parse(raw: &str) -> Result<Self, EmailError> {
        let raw = raw.trim();

        if raw.len() > 254 || !raw.is_ascii() {
            return Err(EmailError::InvalidFormat);
        }

        let (local, domain) = raw.split_once('@').ok_or(EmailError::InvalidFormat)?;

        Ok(Email(String::from(raw)))
    }
}

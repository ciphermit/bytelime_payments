pub struct UserAgent(String);

impl UserAgent {
    const MAX_LEN: usize = 512;
    pub fn new(value: Option<&str>) -> Self {
        match value {
            Some(v) if !v.is_empty() => {
                Self(v.chars().take(Self::MAX_LEN).collect())
            }
            _ => Self::default(),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for UserAgent {
    fn default() -> Self {
        Self (String::from("Unknown"))
    }
}

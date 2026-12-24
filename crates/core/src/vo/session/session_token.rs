use crate::security::secure_token::{Token, TokenHash};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {}

pub type SessionToken = Token<SessionKind>;
pub type SessionTokenHash = TokenHash<SessionKind>;

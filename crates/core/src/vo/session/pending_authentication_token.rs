use crate::security::secure_token::{Token, TokenHash};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingAuthenticationKind {}

pub type PendingAuthenticationToken = Token<PendingAuthenticationKind>;
pub type PendingAuthenticationTokenHash = TokenHash<PendingAuthenticationKind>;
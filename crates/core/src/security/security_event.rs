use crate::vo::identity::auth_method::AuthMethod;
use crate::vo::identity::authenticator_id::AuthenticatorId;
use crate::vo::identity::mfa_method::MfaMethod;
use crate::vo::session::pending_authentication_id::PendingAuthenticationId;
use crate::vo::session::session_id::SessionId;
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginFailureReason {
    IncorrectPassword,
    UserNotFound,
}

#[derive(Serialize)]
pub struct MfaContext {
    pub method: MfaMethod,
    pub pending_authentication_id: PendingAuthenticationId,
}

pub enum SecurityEvent {
    LoginFailed {
        primary_auth_method: AuthMethod,
        reason: LoginFailureReason,
    },
    LoginSucceeded {
        session_id: SessionId,
        primary_auth_method: AuthMethod,
        mfa: Option<MfaContext>,
    },
    MfaChallengeIssued {
        pending_authentication_id: PendingAuthenticationId,
        primary_auth_method: AuthMethod,
        allowed_mfa_methods: Vec<MfaMethod>,
    },
    MfaVerificationFailed {
        pending_authentication_id: PendingAuthenticationId,
        method: MfaMethod,
    },
    Logout {
        session_id: SessionId,
    },
    MfaSetupStarted {
        authenticator_id: AuthenticatorId,
        method: MfaMethod,
        session_id: SessionId,
    },
    MfaEnabled {
        authenticator_id: AuthenticatorId,
        method: MfaMethod,
        session_id: SessionId,
    },
    MfaDisabled {
        authenticator_id: AuthenticatorId,
        method: MfaMethod,
        session_id: SessionId,
    },
    MfaDisableFailed {
        authenticator_id: AuthenticatorId,
        method: MfaMethod,
        session_id: SessionId,
    },
}

impl SecurityEvent {
    pub fn event_type(&self) -> &'static str {
        match self {
            Self::LoginFailed { .. } => "login_failed",
            Self::LoginSucceeded { .. } => "login_succeeded",
            Self::MfaChallengeIssued { .. } => "mfa_challenge_issued",
            Self::MfaVerificationFailed { .. } => "mfa_verification_failed",
            Self::Logout { .. } => "logout",
            Self::MfaSetupStarted { .. } => "mfa_setup_started",
            Self::MfaEnabled { .. } => "mfa_enabled",
            Self::MfaDisabled { .. } => "mfa_disabled",
            Self::MfaDisableFailed { .. } => "mfa_disable_failed",
        }
    }

    pub fn metadata(&self) -> Value {
        match self {
            Self::LoginFailed {
                primary_auth_method,
                reason,
            } => json!({
                "primary_auth_method": primary_auth_method,
                "reason": reason,
            }),
            Self::LoginSucceeded {
                session_id,
                primary_auth_method,
                mfa,
            } => json!({
                "session_id": session_id,
                "primary_auth_method": primary_auth_method,
                "mfa": mfa,
            }),
            Self::MfaChallengeIssued {
                pending_authentication_id,
                primary_auth_method,
                allowed_mfa_methods,
            } => json!({
                "pending_authentication_id": pending_authentication_id,
                "primary_auth_method": primary_auth_method,
                "allowed_mfa_methods": allowed_mfa_methods,
            }),
            Self::MfaVerificationFailed {
                pending_authentication_id,
                method,
            } => json!({
                "pending_authentication_id": pending_authentication_id,
                "method": method,
            }),
            Self::Logout { session_id } => json!({
                "session_id": session_id,
            }),
            Self::MfaSetupStarted {
                session_id,
                authenticator_id,
                method,
            } => json!({
                "session_id": session_id,
                "authenticator_id": authenticator_id,
                "method": method,
            }),
            Self::MfaEnabled {
                session_id,
                authenticator_id,
                method,
            } => json!({
                "session_id": session_id,
                "authenticator_id": authenticator_id,
                "method": method,
            }),
            Self::MfaDisabled {
                session_id,
                authenticator_id,
                method,
            } => json!({
                "session_id": session_id,
                "authenticator_id": authenticator_id,
                "method": method,
            }),
            Self::MfaDisableFailed {
                session_id,
                authenticator_id,
                method,
            } => json!({
                "session_id": session_id,
                "authenticator_id": authenticator_id,
                "method": method,
            }),
        }
    }
}

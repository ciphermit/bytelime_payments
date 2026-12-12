CREATE TABLE user_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash BYTEA NOT NULL UNIQUE,
    primary_auth_method VARCHAR(32) NOT NULL,
    mfa_method VARCHAR(32),
    authenticated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    mfa_verified_at TIMESTAMPTZ,
    ip_address INET,
    user_agent TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    CONSTRAINT user_sessions_mfa_state_check
        CHECK (
            (mfa_method IS NULL AND mfa_verified_at IS NULL)
            OR
            (mfa_method IS NOT NULL AND mfa_verified_at IS NOT NULL)
        ),

    CONSTRAINT user_sessions_expiration_check
        CHECK (expires_at > created_at)
);

-- Retrieve active sessions belonging to a user.
CREATE INDEX user_sessions_active_user_idx
    ON user_sessions (user_id, created_at DESC)
    WHERE revoked_at IS NULL;

-- Find expired sessions during cleanup.
CREATE INDEX user_sessions_expiration_idx
    ON user_sessions (expires_at)
    WHERE revoked_at IS NULL;

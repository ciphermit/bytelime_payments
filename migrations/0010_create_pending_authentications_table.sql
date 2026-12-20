CREATE TABLE pending_authentications (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash BYTEA NOT NULL UNIQUE,
    primary_auth_method VARCHAR(32) NOT NULL,
    allowed_mfa_methods TEXT[] NOT NULL,
    attempts SMALLINT NOT NULL DEFAULT 0,
    ip_address INET,
    user_agent TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    CONSTRAINT pending_auth_attempts_check
        CHECK (attempts >= 0),

    CONSTRAINT pending_auth_state_check
        CHECK (consumed_at IS NULL OR revoked_at IS NULL),

    CONSTRAINT pending_auth_expiration_check
        CHECK (expires_at > created_at)
);

-- Retrieve unfinished authentication attempts for a user.
CREATE INDEX pending_authentications_active_user_idx
    ON pending_authentications (user_id, created_at DESC)
    WHERE consumed_at IS NULL AND revoked_at IS NULL;

-- Find expired pending authentications during cleanup.
CREATE INDEX pending_authentications_expiration_idx
    ON pending_authentications (expires_at)
    WHERE consumed_at IS NULL AND revoked_at IS NULL;
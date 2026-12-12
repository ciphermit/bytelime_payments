CREATE TABLE recovery_codes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash BYTEA NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    CONSTRAINT recovery_codes_state_check
        CHECK (used_at IS NULL OR revoked_at IS NULL)
);

CREATE INDEX recovery_codes_active_user_idx
    ON recovery_codes (user_id, created_at DESC)
    WHERE used_at IS NULL AND revoked_at IS NULL;
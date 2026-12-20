CREATE TABLE user_action_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL
        REFERENCES users(id) ON DELETE CASCADE,

    user_email_id UUID,

    purpose VARCHAR(32) NOT NULL,

    token_hash BYTEA NOT NULL UNIQUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    expires_at TIMESTAMPTZ NOT NULL,

    consumed_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,

    CONSTRAINT user_action_tokens_state_check
        CHECK (consumed_at IS NULL OR revoked_at IS NULL),

    CONSTRAINT user_action_tokens_expiration_check
        CHECK (expires_at > created_at),

    -- Guarantees that the email belongs to the same user.
    CONSTRAINT user_action_tokens_user_email_fk
        FOREIGN KEY (user_id, user_email_id)
        REFERENCES user_emails (user_id, id)
        ON DELETE CASCADE
);

-- Supports the composite FK and email-related token lookups.
CREATE INDEX user_action_tokens_user_email_idx
    ON user_action_tokens (user_id, user_email_id)
    WHERE user_email_id IS NOT NULL;

-- Retrieve active tokens by user and purpose.
CREATE INDEX user_action_tokens_active_user_idx
    ON user_action_tokens (user_id, purpose, created_at DESC)
    WHERE consumed_at IS NULL AND revoked_at IS NULL;

-- Find expired action tokens during cleanup.
CREATE INDEX user_action_tokens_expiration_idx
    ON user_action_tokens (expires_at)
    WHERE consumed_at IS NULL AND revoked_at IS NULL;
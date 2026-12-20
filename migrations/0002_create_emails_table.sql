CREATE TABLE user_emails (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    email VARCHAR(256) NOT NULL,
    normalized_email VARCHAR(256) NOT NULL,
    is_primary BOOLEAN NOT NULL DEFAULT FALSE,
    verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT user_emails_user_id_id_unique
        UNIQUE (user_id, id),

    CONSTRAINT user_emails_normalized_check
        CHECK (normalized_email = LOWER(BTRIM(email))),

    CONSTRAINT user_emails_primary_verified_check
        CHECK (NOT is_primary OR verified_at IS NOT NULL)
);

-- Email must be globally unique regardless of verification status.
CREATE UNIQUE INDEX user_emails_normalized_email_uidx
    ON user_emails (normalized_email);

-- A user can have only one primary email.
CREATE UNIQUE INDEX user_emails_primary_uidx
    ON user_emails (user_id)
    WHERE is_primary = TRUE;

-- Retrieve all emails belonging to a user.
CREATE INDEX user_emails_user_created_idx
    ON user_emails (user_id, created_at DESC);
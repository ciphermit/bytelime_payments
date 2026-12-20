CREATE TABLE totp_credentials (
    authenticator_id UUID PRIMARY KEY REFERENCES user_authenticators(id) ON DELETE CASCADE,
    secret_encrypted BYTEA NOT NULL,
    encryption_key_version SMALLINT NOT NULL,
    algorithm VARCHAR(16) NOT NULL,
    digits SMALLINT NOT NULL DEFAULT 6,
    period_seconds SMALLINT NOT NULL DEFAULT 30,
    last_accepted_counter BIGINT,

    CONSTRAINT totp_digits_check
        CHECK (digits IN (6, 8)),

    CONSTRAINT totp_period_check
        CHECK (period_seconds > 0),

    CONSTRAINT totp_counter_check
        CHECK (last_accepted_counter IS NULL OR last_accepted_counter >= 0),

    CONSTRAINT totp_key_version_check
        CHECK (encryption_key_version > 0)
);
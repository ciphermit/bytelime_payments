CREATE TABLE webauthn_credentials (
    authenticator_id UUID PRIMARY KEY REFERENCES user_authenticators(id) ON DELETE CASCADE,
    credential_id BYTEA NOT NULL,
    public_key BYTEA NOT NULL,
    sign_count BIGINT NOT NULL DEFAULT 0,
    transports TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    aaguid UUID,
    backup_eligible BOOLEAN NOT NULL DEFAULT FALSE,
    backup_state BOOLEAN NOT NULL DEFAULT FALSE,
    CONSTRAINT webauthn_sign_count_check
        CHECK (sign_count >= 0),

    CONSTRAINT webauthn_backup_state_check
        CHECK (NOT backup_state OR backup_eligible)
);

CREATE UNIQUE INDEX webauthn_credentials_credential_id_uidx
    ON webauthn_credentials (credential_id);
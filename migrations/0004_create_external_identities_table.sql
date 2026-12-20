CREATE TABLE external_identities (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider VARCHAR(64) NOT NULL,
    provider_namespace TEXT NOT NULL,
    provider_subject TEXT NOT NULL,
    provider_email VARCHAR(320),
    provider_email_verified BOOLEAN,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ,
    CONSTRAINT external_identities_provider_subject_unique
        UNIQUE (provider_namespace, provider_subject)
);

CREATE INDEX external_identities_user_idx
    ON external_identities (user_id);
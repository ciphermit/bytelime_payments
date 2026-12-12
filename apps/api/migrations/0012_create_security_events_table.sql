CREATE TABLE auth_security_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID
        REFERENCES users(id) ON DELETE SET NULL,

    event_type VARCHAR(64) NOT NULL,

    ip_address INET,
    user_agent TEXT,

    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Retrieve security event history for a user.
CREATE INDEX auth_security_events_user_created_idx
    ON auth_security_events (user_id, created_at DESC);

-- Investigate security events originating from an IP address.
CREATE INDEX auth_security_events_ip_created_idx
    ON auth_security_events (ip_address, created_at DESC);
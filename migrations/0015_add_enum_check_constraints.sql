ALTER TABLE users
    ADD CONSTRAINT check_user_status CHECK (status IN ('active', 'suspended', 'blocked'));

ALTER TABLE user_sessions
    ADD CONSTRAINT check_primary_auth_method CHECK (primary_auth_method IN ('password')),
    ADD CONSTRAINT check_mfa_method CHECK (mfa_method IN ('totp'));

ALTER TABLE pending_authentications
    ADD CONSTRAINT check_primary_auth_method CHECK (primary_auth_method in ('password')),
    ADD CONSTRAINT check_allowed_mfa_methods CHECK (allowed_mfa_methods <@ ARRAY ['totp']::text[]);

ALTER TABLE auth_security_events
    ADD CONSTRAINT check_event_type CHECK (event_type IN ('login_failed', 'login_succeeded', 'mfa_challenge_issued'));
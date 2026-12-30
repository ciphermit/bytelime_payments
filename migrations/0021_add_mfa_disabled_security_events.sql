ALTER TABLE auth_security_events
    DROP CONSTRAINT check_event_type,
    ADD CONSTRAINT check_event_type CHECK (event_type IN
                                           ('login_failed', 'login_succeeded', 'mfa_challenge_issued', 'logout',
                                            'mfa_setup_started', 'mfa_enabled', 'mfa_disabled',
                                            'mfa_disable_failed', 'mfa_verification_failed'));

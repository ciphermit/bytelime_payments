CREATE INDEX user_authenticators_active_user_idx
    ON user_authenticators (user_id)
    WHERE confirmed_at IS NOT NULL AND revoked_at IS NULL;
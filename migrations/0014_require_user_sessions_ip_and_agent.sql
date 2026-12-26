ALTER TABLE user_sessions
    ALTER column ip_address SET NOT NULL,
    ALTER column user_agent SET NOT NULL;
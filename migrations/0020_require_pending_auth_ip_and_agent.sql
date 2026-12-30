ALTER TABLE pending_authentications
    ALTER COLUMN ip_address SET NOT NULL,
    ALTER COLUMN user_agent SET NOT NULL;

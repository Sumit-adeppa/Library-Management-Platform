CREATE TABLE refresh_token_sessions (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL,
    family_id UUID NOT NULL,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    revoked_at TIMESTAMP WITH TIME ZONE NULL,
    replaced_by_hash VARCHAR(64) NULL
);

CREATE INDEX idx_refresh_token_family ON refresh_token_sessions (family_id);
CREATE INDEX idx_refresh_token_expiry ON refresh_token_sessions (expires_at);

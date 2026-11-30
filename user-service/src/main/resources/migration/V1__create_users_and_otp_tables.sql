-- Creates the User Service schema for a new database.
-- IF NOT EXISTS keeps an existing manually-created schema and its data intact.
-- Flyway baselines non-empty legacy schemas at version 0 before applying this migration.
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    email VARCHAR(254) NOT NULL,
    password VARCHAR(255) NOT NULL,
    role VARCHAR(20) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    CONSTRAINT uk_users_username UNIQUE (username),
    CONSTRAINT uk_users_email UNIQUE (email)
);

CREATE TABLE IF NOT EXISTS otp (
    id UUID PRIMARY KEY,
    email VARCHAR(254) NOT NULL,
    code VARCHAR(255) NOT NULL,
    expires_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    sent_at TIMESTAMP WITHOUT TIME ZONE NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_otp_email_lower ON otp (lower(email));
CREATE INDEX IF NOT EXISTS idx_otp_expires_at ON otp (expires_at);

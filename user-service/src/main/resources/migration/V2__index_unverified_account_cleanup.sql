-- Support bounded cleanup of abandoned registrations and their short-lived OTP rows.
CREATE INDEX IF NOT EXISTS idx_users_unverified_created_at
    ON users (created_at)
    WHERE enabled = FALSE;

CREATE INDEX IF NOT EXISTS idx_otp_email
    ON otp (email);

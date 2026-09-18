DROP TABLE IF EXISTS email_verification_code_properties;
DROP TABLE IF EXISTS verification_token_methods;
DROP TABLE IF EXISTS verification_tokens;

CREATE TABLE email_verification_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(254) NOT NULL,
    purpose VARCHAR(32) NOT NULL,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    session_id VARCHAR(36) NOT NULL,
    is_verified BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX email_verification_tokens_token_hash_idx
    ON email_verification_tokens(token_hash);
CREATE INDEX email_verification_tokens_expires_at_idx
    ON email_verification_tokens(expires_at);

DROP INDEX IF EXISTS email_verification_codes_created_at_idx;
CREATE INDEX email_verification_codes_email_code_hash_expires_at_idx
    ON email_verification_codes(email, code_hash, expires_at);
CREATE INDEX email_verification_codes_email_idx
    ON email_verification_codes(email);
CREATE INDEX email_verification_codes_expires_at_idx
    ON email_verification_codes(expires_at);

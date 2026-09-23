CREATE TABLE login_attempts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(254) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX login_attempts_email_created_at_idx
    ON login_attempts (email, created_at);

CREATE INDEX login_attempts_created_at_idx
    ON login_attempts (created_at);

ALTER TABLE email_verification_tokens
    ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;

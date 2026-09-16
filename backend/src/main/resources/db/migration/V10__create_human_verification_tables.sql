CREATE TABLE verification_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    access_key VARCHAR(32) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX verification_tokens_expires_at_idx ON verification_tokens(expires_at);

CREATE TABLE verification_token_methods (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    verification_token_id UUID NOT NULL REFERENCES verification_tokens(id) ON DELETE CASCADE,
    method_name VARCHAR(32) NOT NULL,
    is_verified BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX verification_token_methods_verification_token_id_idx
    ON verification_token_methods(verification_token_id);

CREATE TABLE email_verification_code_properties (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(254) NOT NULL,
    verification_token_method_id UUID NOT NULL UNIQUE
        REFERENCES verification_token_methods(id) ON DELETE CASCADE
);

CREATE TABLE email_verification_codes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(254) NOT NULL,
    code_hash VARCHAR(64) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX email_verification_codes_email_expires_at_created_at_idx
    ON email_verification_codes(email, expires_at, created_at);

CREATE INDEX email_verification_codes_created_at_idx
    ON email_verification_codes(created_at);

CREATE TABLE two_factor_failed_attempts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    type VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX two_factor_failed_attempts_account_id_type_created_at_idx
    ON two_factor_failed_attempts (account_id, type, created_at);

CREATE INDEX two_factor_failed_attempts_account_id_type_idx
    ON two_factor_failed_attempts (account_id, type);

CREATE INDEX two_factor_failed_attempts_account_id_idx
    ON two_factor_failed_attempts (account_id);

CREATE INDEX two_factor_failed_attempts_type_created_at_idx
    ON two_factor_failed_attempts (type, created_at);

CREATE TABLE two_factor_recovery_codes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    code_hash VARCHAR(64) NOT NULL,
    used_at TIMESTAMPTZ
);

CREATE INDEX two_factor_recovery_codes_account_id_code_hash_idx
    ON two_factor_recovery_codes (account_id, code_hash);

CREATE INDEX two_factor_recovery_codes_account_id_idx
    ON two_factor_recovery_codes (account_id);

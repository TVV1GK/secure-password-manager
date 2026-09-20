DROP INDEX IF EXISTS two_factor_recovery_codes_account_id_code_hash_idx;

ALTER TABLE two_factor_recovery_codes
    ADD CONSTRAINT two_factor_recovery_codes_account_code_hash_key
    UNIQUE (account_id, code_hash);

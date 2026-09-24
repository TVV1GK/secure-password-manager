CREATE INDEX email_verification_tokens_token_hash_expires_at_idx
    ON email_verification_tokens(token_hash, expires_at);

CREATE INDEX email_verification_tokens_session_id_purpose_idx
    ON email_verification_tokens(session_id, purpose);

CREATE INDEX login_attempts_email_idx
    ON login_attempts(email);

CREATE INDEX two_factor_recovery_codes_account_id_used_at_idx
    ON two_factor_recovery_codes(account_id, used_at);

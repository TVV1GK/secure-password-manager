ALTER TABLE accounts
    DROP COLUMN two_factor_enabled;

ALTER TABLE accounts
    RENAME COLUMN two_factor_secret TO totp_secret;

ALTER TABLE accounts
    ALTER COLUMN totp_secret TYPE VARCHAR(64);

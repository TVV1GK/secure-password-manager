ALTER TABLE accounts
    ALTER COLUMN totp_secret TYPE VARCHAR(128);

ALTER TABLE accounts
    RENAME COLUMN totp_secret TO encrypted_totp_secret;

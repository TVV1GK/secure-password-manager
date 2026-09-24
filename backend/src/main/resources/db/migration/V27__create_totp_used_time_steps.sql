CREATE TABLE totp_used_time_steps (
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    time_step BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, time_step)
);

CREATE INDEX totp_used_time_steps_account_id_idx
    ON totp_used_time_steps (account_id);

CREATE INDEX totp_used_time_steps_created_at_idx
    ON totp_used_time_steps (created_at);

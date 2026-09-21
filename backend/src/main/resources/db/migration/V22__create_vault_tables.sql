CREATE TABLE vault_items (
    id UUID NOT NULL,
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    data TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    version BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (id, account_id),
    CONSTRAINT vault_items_data_size_check CHECK (octet_length(data) <= 32768)
);

CREATE INDEX vault_items_account_id_idx
    ON vault_items (account_id);

CREATE TABLE vault_events (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    vault_item_id UUID NOT NULL,
    action VARCHAR(32) NOT NULL,
    version BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (id, account_id),
    CONSTRAINT vault_events_account_id_version_key UNIQUE (account_id, version)
);

CREATE INDEX vault_events_account_id_vault_item_id_version_idx
    ON vault_events (account_id, vault_item_id, version);

CREATE INDEX vault_events_account_id_vault_item_id_idx
    ON vault_events (account_id, vault_item_id);

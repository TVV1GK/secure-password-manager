ALTER TABLE pending_registrations
    ADD COLUMN updated_at TIMESTAMPTZ NOT NULL DEFAULT now();

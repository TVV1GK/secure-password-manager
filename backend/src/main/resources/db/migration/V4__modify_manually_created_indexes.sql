-- Drop manually created indexes that PostgreSQL creates automatically
DROP INDEX IF EXISTS idx_accounts_email;
DROP INDEX IF EXISTS idx_pending_registrations_email;

-- Rename manually created indexes so it matches PostgreSQL's naming convention
ALTER INDEX IF EXISTS idx_pending_registrations_expires_at
    RENAME TO pending_registrations_expires_at_idx;

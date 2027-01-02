-- v0.7.3 query/retention indexes and cleanup of redundant queue index.
--
-- Rollback SQL (if needed):
--   DROP INDEX IF EXISTS webhook_events_dlq_idx;
--   DROP INDEX IF EXISTS webhook_events_expires_idx;
--   DROP INDEX IF EXISTS webhook_events_erased_at_idx;
--   DROP INDEX IF EXISTS password_reset_codes_expires_idx;
--   DROP INDEX IF EXISTS audit_logs_created_at_idx;
--   CREATE INDEX IF NOT EXISTS webhook_events_due_idx
--     ON webhook_events (next_attempt_at, lease_expires_at)
--     WHERE status IN ('accepted', 'retrying');

CREATE INDEX IF NOT EXISTS webhook_events_dlq_idx
  ON webhook_events (received_at)
  WHERE status = 'dlq';

CREATE INDEX IF NOT EXISTS webhook_events_expires_idx
  ON webhook_events (expires_at)
  WHERE status <> 'erased';

CREATE INDEX IF NOT EXISTS webhook_events_erased_at_idx
  ON webhook_events (erased_at)
  WHERE status = 'erased';

CREATE INDEX IF NOT EXISTS password_reset_codes_expires_idx
  ON password_reset_codes (expires_at);

CREATE INDEX IF NOT EXISTS audit_logs_created_at_idx
  ON audit_logs (created_at);

-- Redundant with webhook_events_due_lease_idx (status, next_attempt_at, lease_expires_at).
DROP INDEX IF EXISTS webhook_events_due_idx;

-- v0.7.4 rule backfill index and redundant queue index check (DH-06).
-- Note: src/db/migrate.ts wraps each migration file in a transaction, so this
-- uses standard CREATE INDEX IF NOT EXISTS. For very large production tables,
-- operators may pre-create the index manually outside a transaction with
-- CREATE INDEX CONCURRENTLY before deploying.
--
-- Rollback SQL (if needed):
--   DROP INDEX IF EXISTS webhook_events_drift_backfill_idx;
--   CREATE INDEX IF NOT EXISTS webhook_events_queue_idx
--     ON webhook_events (status, next_attempt_at)
--     WHERE status IN ('accepted', 'retrying');

CREATE INDEX IF NOT EXISTS webhook_events_drift_backfill_idx
  ON webhook_events (endpoint_id, owner_id, schema_fingerprint)
  WHERE status = 'drift_detected';

-- Verified via EXPLAIN (ANALYZE, BUFFERS) on PostgreSQL 18.7: strictly a prefix
-- of webhook_events_due_lease_idx (status, next_attempt_at, lease_expires_at)
-- with the identical partial predicate WHERE status IN ('accepted', 'retrying').
DROP INDEX IF EXISTS webhook_events_queue_idx;

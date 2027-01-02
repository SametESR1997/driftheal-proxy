-- Align DB constraints with runtime enforcement:
-- 1) endpoints.max_body_bytes cannot exceed the 1 MiB global body limit (1048576 bytes).
-- 2) webhook_events.status excludes unused legacy values ('valid', 'healed').
--
-- Rollback SQL (if needed):
--   ALTER TABLE endpoints DROP CONSTRAINT IF EXISTS endpoints_max_body_bytes_check;
--   ALTER TABLE endpoints ADD CONSTRAINT endpoints_max_body_bytes_check
--     CHECK (max_body_bytes BETWEEN 1024 AND 10485760);
--   ALTER TABLE webhook_events DROP CONSTRAINT IF EXISTS webhook_events_status_check;
--   ALTER TABLE webhook_events ADD CONSTRAINT webhook_events_status_check
--     CHECK (status IN ('accepted', 'valid', 'healed', 'drift_detected', 'delivered', 'retrying', 'dlq', 'erased'));

DO $$
BEGIN
  -- Clamp legacy pre-0.7.2 rows above the 1 MiB global body limit so upgrades never crash-loop.
  UPDATE endpoints SET max_body_bytes = 1048576 WHERE max_body_bytes > 1048576;
  ALTER TABLE endpoints DROP CONSTRAINT IF EXISTS endpoints_max_body_bytes_check;
  ALTER TABLE endpoints
    ADD CONSTRAINT endpoints_max_body_bytes_check
    CHECK (max_body_bytes BETWEEN 1024 AND 1048576);
END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM webhook_events WHERE status IN ('valid', 'healed')) THEN
    RAISE EXCEPTION 'Cannot tighten webhook_events_status_check while rows use valid or healed status';
  END IF;
  ALTER TABLE webhook_events DROP CONSTRAINT IF EXISTS webhook_events_status_check;
  ALTER TABLE webhook_events
    ADD CONSTRAINT webhook_events_status_check
    CHECK (status IN ('accepted', 'drift_detected', 'delivered', 'retrying', 'dlq', 'erased'));
END $$;

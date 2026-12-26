ALTER TABLE webhook_events
  ADD COLUMN IF NOT EXISTS lease_expires_at timestamptz,
  ADD COLUMN IF NOT EXISTS lease_owner text;

CREATE INDEX IF NOT EXISTS webhook_events_due_idx
  ON webhook_events (next_attempt_at, lease_expires_at)
  WHERE status IN ('accepted', 'retrying');

CREATE INDEX IF NOT EXISTS webhook_events_expired_lease_idx
  ON webhook_events (lease_expires_at)
  WHERE status IN ('accepted', 'retrying') AND lease_expires_at IS NOT NULL;

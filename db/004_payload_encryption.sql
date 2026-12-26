-- Add encrypted payload columns while retaining legacy plaintext columns for
-- zero-downtime phased migration and safe rollback verification.
ALTER TABLE webhook_events
  ADD COLUMN IF NOT EXISTS raw_body_encrypted text,
  ADD COLUMN IF NOT EXISTS transformed_body_encrypted text;

CREATE INDEX IF NOT EXISTS webhook_events_legacy_plaintext_idx
  ON webhook_events (id)
  WHERE status <> 'erased'
    AND (
      (raw_body IS NOT NULL AND raw_body_encrypted IS NULL)
      OR (transformed_body IS NOT NULL AND transformed_body_encrypted IS NULL)
    );

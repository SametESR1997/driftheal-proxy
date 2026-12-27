ALTER TABLE users
  ADD COLUMN IF NOT EXISTS fail_open_enabled boolean NOT NULL DEFAULT true;

ALTER TABLE endpoints
  ADD COLUMN IF NOT EXISTS drift_policy text;

UPDATE endpoints SET drift_policy = 'hold' WHERE drift_policy IS NULL;

ALTER TABLE endpoints
  ALTER COLUMN drift_policy SET DEFAULT 'hold',
  ALTER COLUMN drift_policy SET NOT NULL;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'endpoints'::regclass
      AND conname = 'endpoints_drift_policy_check'
  ) THEN
    ALTER TABLE endpoints
      ADD CONSTRAINT endpoints_drift_policy_check
      CHECK (drift_policy IN ('hold', 'deliver_original'));
  END IF;
END $$;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'endpoints'::regclass
      AND conname = 'endpoints_provider_allowed_check'
  ) THEN
    ALTER TABLE endpoints DROP CONSTRAINT IF EXISTS endpoints_provider_check;
    ALTER TABLE endpoints
      ADD CONSTRAINT endpoints_provider_allowed_check
      CHECK (provider IN ('custom', 'n8n', 'make', 'zapier', 'shopify', 'stripe', 'standard_webhooks'))
      NOT VALID;
  END IF;
END $$;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'endpoints'::regclass
      AND conname = 'endpoints_auth_type_allowed_check'
  ) THEN
    ALTER TABLE endpoints DROP CONSTRAINT IF EXISTS endpoints_auth_type_check;
    ALTER TABLE endpoints
      ADD CONSTRAINT endpoints_auth_type_allowed_check
      CHECK (auth_type IN ('shared_secret', 'bearer', 'basic', 'shopify_hmac', 'stripe_signature', 'standard_webhooks'))
      NOT VALID;
  END IF;
END $$;

ALTER TABLE webhook_events
  ADD COLUMN IF NOT EXISTS lease_generation bigint NOT NULL DEFAULT 0;

ALTER TABLE audit_logs
  ADD COLUMN IF NOT EXISTS metadata jsonb NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS webhook_events_owner_page_idx
  ON webhook_events (owner_id, received_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS webhook_events_owner_status_page_idx
  ON webhook_events (owner_id, status, received_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS webhook_events_owner_provider_page_idx
  ON webhook_events (owner_id, provider, received_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS webhook_events_owner_idempotency_idx
  ON webhook_events (owner_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS webhook_events_due_lease_idx
  ON webhook_events (status, next_attempt_at, lease_expires_at)
  WHERE status IN ('accepted', 'retrying');

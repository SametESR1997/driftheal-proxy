CREATE TABLE IF NOT EXISTS users (
  id uuid PRIMARY KEY,
  email text UNIQUE,
  name text,
  password_hash text,
  created_at timestamptz NOT NULL DEFAULT now(),
  erased_at timestamptz
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash text PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions (user_id);
CREATE INDEX IF NOT EXISTS sessions_expires_idx ON sessions (expires_at);

CREATE TABLE IF NOT EXISTS endpoints (
  id uuid PRIMARY KEY,
  owner_id uuid NOT NULL REFERENCES users(id),
  name text NOT NULL,
  provider text NOT NULL CHECK (provider IN ('custom', 'n8n', 'make', 'zapier', 'shopify', 'stripe')),
  target_url text NOT NULL,
  auth_type text NOT NULL CHECK (auth_type IN ('shared_secret', 'bearer', 'basic', 'shopify_hmac', 'stripe_signature')),
  auth_config_encrypted text,
  target_secret_encrypted text,
  mode text NOT NULL DEFAULT 'safe' CHECK (mode IN ('safe', 'auto_heal')),
  golden_schema jsonb,
  active boolean NOT NULL DEFAULT true,
  retention_days integer NOT NULL DEFAULT 30 CHECK (retention_days BETWEEN 1 AND 365),
  max_body_bytes integer NOT NULL DEFAULT 1048576 CHECK (max_body_bytes BETWEEN 1024 AND 10485760),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS endpoints_owner_idx ON endpoints (owner_id);

CREATE TABLE IF NOT EXISTS healing_rules (
  id uuid PRIMARY KEY,
  endpoint_id uuid NOT NULL REFERENCES endpoints(id),
  owner_id uuid NOT NULL REFERENCES users(id),
  schema_fingerprint text NOT NULL,
  jsonata_expression text NOT NULL,
  explanation text NOT NULL,
  sample_diff_masked jsonb,
  status text NOT NULL CHECK (status IN ('proposed', 'approved', 'rejected', 'superseded')),
  version integer NOT NULL,
  usage_count integer NOT NULL DEFAULT 0,
  approved_by uuid REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS healing_rules_endpoint_fp_idx
  ON healing_rules (endpoint_id, schema_fingerprint, status);

CREATE TABLE IF NOT EXISTS webhook_events (
  id uuid PRIMARY KEY,
  endpoint_id uuid NOT NULL REFERENCES endpoints(id),
  owner_id uuid NOT NULL REFERENCES users(id),
  provider text NOT NULL,
  idempotency_key text,
  content_type text,
  safe_headers jsonb,
  raw_body bytea,
  raw_body_sha256 text NOT NULL,
  transformed_body jsonb,
  schema_fingerprint text,
  drift_summary jsonb,
  rule_id uuid REFERENCES healing_rules(id),
  auth_method text NOT NULL,
  status text NOT NULL CHECK (
    status IN ('accepted', 'valid', 'healed', 'drift_detected', 'delivered', 'retrying', 'dlq', 'erased')
  ),
  attempt_count integer NOT NULL DEFAULT 0,
  next_attempt_at timestamptz,
  last_error text,
  received_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  erased_at timestamptz
);

CREATE UNIQUE INDEX IF NOT EXISTS webhook_events_idempotency_uidx
  ON webhook_events (endpoint_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS webhook_events_queue_idx
  ON webhook_events (status, next_attempt_at)
  WHERE status IN ('accepted', 'retrying');

CREATE INDEX IF NOT EXISTS webhook_events_owner_idx
  ON webhook_events (owner_id, received_at DESC);

CREATE TABLE IF NOT EXISTS delivery_attempts (
  id uuid PRIMARY KEY,
  event_id uuid NOT NULL REFERENCES webhook_events(id),
  attempt_number integer NOT NULL,
  status_code integer,
  error_code text,
  duration_ms integer NOT NULL,
  attempted_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS delivery_attempts_event_idx
  ON delivery_attempts (event_id, attempt_number);

-- No FK to users so pseudonymized audit history survives erasure.
CREATE TABLE IF NOT EXISTS audit_logs (
  id uuid PRIMARY KEY,
  user_ref text NOT NULL,
  action text NOT NULL,
  resource_type text NOT NULL,
  resource_id text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS api_tokens (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash char(64) NOT NULL UNIQUE,
  prefix text NOT NULL,
  scopes text[] NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  last_used_at timestamptz,
  revoked_at timestamptz,
  CONSTRAINT api_tokens_prefix_check CHECK (prefix ~ '^dhp_[A-Za-z0-9_-]{8,16}$'),
  CONSTRAINT api_tokens_scopes_check CHECK (
    cardinality(scopes) BETWEEN 1 AND 7 AND
    scopes <@ ARRAY['endpoints:read','endpoints:write','events:read','events:replay','rules:read','rules:write','tunnels:open']::text[]
  ),
  CONSTRAINT api_tokens_expiry_check CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS api_tokens_owner_created_idx ON api_tokens(owner_id, created_at DESC);
CREATE INDEX IF NOT EXISTS api_tokens_live_hash_idx ON api_tokens(token_hash) WHERE revoked_at IS NULL;

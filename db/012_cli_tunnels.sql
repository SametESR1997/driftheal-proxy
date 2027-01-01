ALTER TABLE endpoints
  ADD COLUMN IF NOT EXISTS target_kind text NOT NULL DEFAULT 'http';

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'endpoints_target_kind_check'
  ) THEN
    ALTER TABLE endpoints
      ADD CONSTRAINT endpoints_target_kind_check
      CHECK (target_kind IN ('http', 'cli_tunnel'));
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS endpoints_tunnel_owner_idx
  ON endpoints(owner_id, id) WHERE target_kind = 'cli_tunnel';

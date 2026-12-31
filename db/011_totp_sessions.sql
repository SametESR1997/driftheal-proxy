ALTER TABLE users
  ADD COLUMN IF NOT EXISTS totp_secret_encrypted text,
  ADD COLUMN IF NOT EXISTS totp_pending_secret_encrypted text,
  ADD COLUMN IF NOT EXISTS totp_enabled_at timestamptz,
  ADD COLUMN IF NOT EXISTS totp_last_counter bigint NOT NULL DEFAULT -1;

ALTER TABLE sessions
  ADD COLUMN IF NOT EXISTS session_id uuid NOT NULL DEFAULT gen_random_uuid(),
  ADD COLUMN IF NOT EXISTS last_seen_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN IF NOT EXISTS device_label text NOT NULL DEFAULT 'Unknown device';

CREATE UNIQUE INDEX IF NOT EXISTS sessions_session_id_idx ON sessions(session_id);
CREATE INDEX IF NOT EXISTS sessions_user_last_seen_idx ON sessions(user_id, last_seen_at DESC);

CREATE TABLE IF NOT EXISTS totp_recovery_codes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash char(64) NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  used_at timestamptz,
  CONSTRAINT totp_recovery_codes_hash_user_unique UNIQUE(user_id, code_hash)
);

CREATE INDEX IF NOT EXISTS totp_recovery_codes_live_idx
  ON totp_recovery_codes(user_id) WHERE used_at IS NULL;

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS legal_accepted_at timestamptz,
  ADD COLUMN IF NOT EXISTS legal_version text;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'users_legal_version_length_check'
  ) THEN
    ALTER TABLE users
      ADD CONSTRAINT users_legal_version_length_check
      CHECK (legal_version IS NULL OR char_length(legal_version) BETWEEN 1 AND 64);
  END IF;
END $$;

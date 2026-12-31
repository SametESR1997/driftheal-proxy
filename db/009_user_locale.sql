ALTER TABLE users
  ADD COLUMN IF NOT EXISTS locale text;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'users_locale_check'
  ) THEN
    ALTER TABLE users
      ADD CONSTRAINT users_locale_check CHECK (locale IS NULL OR locale IN ('en', 'de', 'pt-BR', 'ja', 'fr', 'es'));
  END IF;
END $$;

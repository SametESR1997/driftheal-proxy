DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'endpoints'::regclass
      AND conname = 'endpoints_provider_allowed_check'
      AND NOT convalidated
  ) THEN
    ALTER TABLE endpoints VALIDATE CONSTRAINT endpoints_provider_allowed_check;
  END IF;
END $$;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'endpoints'::regclass
      AND conname = 'endpoints_auth_type_allowed_check'
      AND NOT convalidated
  ) THEN
    ALTER TABLE endpoints VALIDATE CONSTRAINT endpoints_auth_type_allowed_check;
  END IF;
END $$;

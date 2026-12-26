ALTER TABLE endpoints
  ADD COLUMN IF NOT EXISTS mask_paths jsonb NOT NULL DEFAULT '[]'::jsonb;

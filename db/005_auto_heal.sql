ALTER TABLE healing_rules
  ADD COLUMN IF NOT EXISTS source text NOT NULL DEFAULT 'manual'
  CHECK (source IN ('manual', 'deterministic', 'ai'));

ALTER TABLE webhook_events
  ADD COLUMN IF NOT EXISTS heal_decision jsonb;

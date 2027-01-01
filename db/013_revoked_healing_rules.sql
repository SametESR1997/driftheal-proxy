ALTER TABLE healing_rules
  DROP CONSTRAINT IF EXISTS healing_rules_status_check;

ALTER TABLE healing_rules
  ADD CONSTRAINT healing_rules_status_check
  CHECK (status IN ('proposed', 'approved', 'rejected', 'superseded', 'revoked'));

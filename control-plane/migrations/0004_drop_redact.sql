-- The engine emits only allow/warn/block. `redact` was accepted by the API and the
-- CHECK constraint but nothing could ever produce it, which overstated what the
-- product does. No row can exist with this value, so narrowing the constraint is safe.
ALTER TABLE audit_events DROP CONSTRAINT IF EXISTS audit_events_action_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_action_check
  CHECK (action IN ('allow', 'warn', 'block'));

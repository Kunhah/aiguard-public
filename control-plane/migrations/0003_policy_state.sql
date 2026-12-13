-- A repository has at most one active version. Publishing a new version supersedes the
-- previous one rather than leaving several rows indistinguishably 'active'.
ALTER TABLE policies DROP CONSTRAINT IF EXISTS policies_state_check;
ALTER TABLE policies ADD CONSTRAINT policies_state_check
  CHECK (state IN ('active', 'superseded', 'revoked'));

-- Backfill: for each repository keep only the newest active row active.
UPDATE policies p SET state = 'superseded'
WHERE p.state = 'active'
  AND EXISTS (
    SELECT 1 FROM policies q
    WHERE q.repository_id = p.repository_id
      AND q.state = 'active'
      AND q.version > p.version
  );

-- Enforce the invariant from here on.
CREATE UNIQUE INDEX IF NOT EXISTS policies_single_active_idx
  ON policies (repository_id) WHERE state = 'active';

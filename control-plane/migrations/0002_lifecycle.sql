-- Token lifecycle: rotation-friendly public identifiers, expiry, and per-repository
-- scoping so an agent credential cannot read another client's policy.
ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS token_id TEXT;
ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
ALTER TABLE api_tokens ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ;

UPDATE api_tokens SET token_id = 'legacy-' || substr(token_hash, 1, 16) WHERE token_id IS NULL;
ALTER TABLE api_tokens ALTER COLUMN token_id SET NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS api_tokens_token_id_idx ON api_tokens (token_id);

-- Least-privilege scoping. An agent token with no rows here can read no policy at all.
CREATE TABLE IF NOT EXISTS token_repositories (
  token_id TEXT NOT NULL REFERENCES api_tokens (token_id) ON DELETE CASCADE,
  repository_id TEXT NOT NULL,
  PRIMARY KEY (token_id, repository_id)
);

-- Policy lifecycle. History is immutable: a superseded or revoked version is never
-- deleted or rewritten, only marked.
ALTER TABLE policies ADD COLUMN IF NOT EXISTS state TEXT NOT NULL DEFAULT 'active';
ALTER TABLE policies ADD COLUMN IF NOT EXISTS issued_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE policies ADD COLUMN IF NOT EXISTS expires_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE policies ADD COLUMN IF NOT EXISTS policy_sha256 CHAR(64) NOT NULL DEFAULT '';
ALTER TABLE policies ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'policies_state_check') THEN
    ALTER TABLE policies ADD CONSTRAINT policies_state_check
      CHECK (state IN ('active', 'revoked'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'policies_client_check') THEN
    ALTER TABLE policies ADD CONSTRAINT policies_client_check
      CHECK (length(client) > 0 AND length(client) <= 128);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'policies_repository_check') THEN
    ALTER TABLE policies ADD CONSTRAINT policies_repository_check
      CHECK (length(repository_id) > 0 AND length(repository_id) <= 256);
  END IF;
END $$;

-- Idempotent audit ingestion. A retried delivery collapses onto the same row.
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS event_id CHAR(64);
CREATE UNIQUE INDEX IF NOT EXISTS audit_events_event_id_idx
  ON audit_events (event_id) WHERE event_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS audit_events_query_idx
  ON audit_events (repository_id, received_at DESC);

-- Administrative action trail. Records who did what, never the policy body itself.
CREATE TABLE IF NOT EXISTS admin_audit (
  id UUID PRIMARY KEY,
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  actor_token_id TEXT NOT NULL,
  action TEXT NOT NULL,
  subject TEXT NOT NULL,
  detail TEXT,
  correlation_id TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS admin_audit_time_idx ON admin_audit (occurred_at DESC);

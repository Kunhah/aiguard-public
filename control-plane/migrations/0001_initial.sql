CREATE TABLE IF NOT EXISTS api_tokens (
  token_hash CHAR(64) PRIMARY KEY,
  role TEXT NOT NULL CHECK (role IN ('admin', 'agent')),
  label TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS policies (
  id UUID PRIMARY KEY,
  client TEXT NOT NULL,
  repository_id TEXT NOT NULL,
  version INTEGER NOT NULL CHECK (version > 0),
  policy_yaml TEXT NOT NULL,
  signature TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (repository_id, version)
);

CREATE INDEX IF NOT EXISTS policies_current_idx ON policies (repository_id, version DESC);

CREATE TABLE IF NOT EXISTS audit_events (
  id UUID PRIMARY KEY,
  received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  event_timestamp BIGINT NOT NULL,
  client TEXT NOT NULL,
  repository_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  rule TEXT,
  action TEXT NOT NULL CHECK (action IN ('allow', 'warn', 'redact', 'block')),
  content_hash CHAR(64) NOT NULL
);

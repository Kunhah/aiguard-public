# Self-hosted control plane

The control plane distributes signed policy and receives privacy-preserving audit
metadata. It is deliberately outside the enforcement path: the hook decides from a
locally verified cache and never consults the network during a tool call.

## Security model in one paragraph

Agents pin the Ed25519 **public** key out of band. The control plane signs an envelope
binding repository, client, version, issue time, expiry, and a SHA-256 of the policy
bytes; the policy body travels alongside it. A response can therefore never introduce
its own signing key, retarget a policy, alter its contents, or replay an old version.
Agent tokens are scoped to named repositories, so one client's credential cannot reach
another client's policy or audit trail.

## Endpoints

| Method | Path | Role | Notes |
| --- | --- | --- | --- |
| `GET` | `/health` | none | liveness only |
| `POST` | `/v1/admin/policies` | admin | validates schema, allocates the next version, signs |
| `GET` | `/v1/admin/policies/{repository_id}` | admin | immutable history, metadata and digests only, paginated |
| `POST` | `/v1/admin/policies/{repository_id}/revoke` | admin | marks the active version revoked; history is retained |
| `POST` | `/v1/admin/tokens` | admin | issues a token; the secret is returned exactly once |
| `GET` | `/v1/admin/tokens` | admin | lists tokens; never returns secret material |
| `DELETE` | `/v1/admin/tokens/{token_id}` | admin | revokes by public identifier |
| `GET` | `/v1/admin/audit-events` | admin | filter by repository/client/action, keyset pagination |
| `GET` | `/v1/admin/signing-key` | admin | the public key, for confirming an out-of-band pin |
| `GET` | `/v1/agent/policies/{repository_id}` | agent, scoped | freshly signed, short-lived envelope |
| `POST` | `/v1/agent/audit-events` | agent | idempotent batch ingest, returns accepted ids |

Requests are rate-limited per credential (`AIGUARD_RATE_LIMIT_PER_MINUTE`, default 120)
before any database work, so a flood of invalid tokens cannot exhaust the connection
pool. Exceeding the budget returns `429`. This is per-instance, in-process state;
connection-level limiting belongs in the reverse proxy (see `deploy/`).

Errors are structured: `{"error": "...", "correlation_id": "..."}`. The message is
always a fixed string; internal detail is logged against the correlation id and never
returned. Request bodies are capped at 512 KiB and batches at 1000 events.

## Policy states

A version is `active`, `superseded`, or `revoked`. Publishing a new version supersedes
the previous one in the same transaction, and a unique partial index enforces **at most
one active version per repository**. History is append-only: superseding and revoking
mark rows, never delete or rewrite them. `GET /v1/agent/policies/{repository_id}`
serves only the active version, so a repository whose policy has been revoked returns
`404` and its agents fail closed once their cache ages out.

## Why policies are re-signed at fetch time

Serving the creation-time signature forever would make the agent's expiry and
maximum-age checks meaningless. Signing a short-lived envelope on each fetch means a
revoked or superseded policy simply stops being renewed, and any cached copy ages out
and fails closed. `AIGUARD_POLICY_TTL_SECS` (default 86400, minimum 60) sets the TTL;
it should be comfortably larger than your agents' refresh interval and comfortably
smaller than the longest outage you are willing to keep enforcing through.

## Start locally

```sh
cp .env.example .env
# Replace every placeholder with cryptographically random values:
#   POSTGRES_PASSWORD=$(openssl rand -base64 32)
#   AIGUARD_BOOTSTRAP_TOKEN=$(openssl rand -base64 32)
#   AIGUARD_SIGNING_KEY=$(openssl rand -base64 32)
docker compose up --build -d
curl http://127.0.0.1:8088/health
```

Compose publishes only on `127.0.0.1:8088`. The bootstrap token is an admin recovery
credential: store it in a secrets manager, create a named admin token, and never give
it to an agent.

## Pinning the signing key

This is the root of trust. Distribute the base64 public key to agents through your
configuration management, MDM, or secrets manager — the same channel you already trust
to place the binary. The `GET /v1/admin/signing-key` endpoint exists to *confirm* a pin,
not to establish one; fetching a key from the same service that will later use it is
trust-on-first-use and defeats the point.

```sh
# one base64 key per line; multiple lines are accepted so keys can be rotated
install -m 600 /dev/null /etc/aiguard/pinned-keys.txt
printf '%s\n' "$PUBLIC_KEY_BASE64" > /etc/aiguard/pinned-keys.txt
```

To rotate: distribute the new public key alongside the old one, switch the control
plane's `AIGUARD_SIGNING_KEY`, then remove the retired line once every agent has the
new key.

## Administrative flow

```sh
curl --fail-with-body http://127.0.0.1:8088/v1/admin/policies \
  -H "Authorization: Bearer $AIGUARD_BOOTSTRAP_TOKEN" \
  -H 'Content-Type: application/json' \
  --data-binary @examples/create-hospital-policy.json

# An agent token must name the repositories it may read. Unscoped agent tokens are
# rejected, and an expiry is strongly recommended.
curl --fail-with-body http://127.0.0.1:8088/v1/admin/tokens \
  -H "Authorization: Bearer $AIGUARD_BOOTSTRAP_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"label":"hospital-a-ci","role":"agent",
       "repositories":["hospital-a-app"],"expires_in_secs":2592000}'
```

The token is returned once, as `aig_<token_id>_<secret>`. The `token_id` is the public
half: it appears in admin listings and in the audit trail, and it is what you pass to
`DELETE /v1/admin/tokens/{token_id}`. Deliver the secret through a secrets manager, not
a repository or shell history.

`repository.root` in the policy body is resolved on the *agent's* machine, relative to
the directory holding the policy cache. The control plane cannot validate it and does
not try.

## Agent flow

```sh
export AIGUARD_AGENT_TOKEN='issued-agent-token'

aiguard fetch-policy --url https://control.internal \
  --repository hospital-a-app \
  --signing-key /etc/aiguard/pinned-keys.txt \
  --output /etc/aiguard/policy.signed.json

aiguard hook --managed-policy /etc/aiguard/policy.signed.json \
  --signing-key /etc/aiguard/pinned-keys.txt \
  --max-policy-age 86400 \
  --audit /var/log/aiguard/audit.jsonl \
  --queue /var/lib/aiguard/queue.jsonl \
  --enforce-exit-code

# Drain telemetry on a timer; this never blocks developer work.
aiguard forward --url https://control.internal --queue /var/lib/aiguard/queue.jsonl
aiguard queue-status --queue /var/lib/aiguard/queue.jsonl
```

`fetch-policy` refuses an unpinned signing key, a bad signature, a repository or client
mismatch, a digest mismatch, an expired or too-old envelope, a version that is not
newer than the installed one, an oversized response, and a policy that fails local
validation. It installs the cache atomically with `0600` permissions. On any failure
the previous verified cache stays in place — and that cache will itself fail closed
once it exceeds `--max-policy-age`.

Bearer tokens are refused over plaintext HTTP to non-loopback hosts unless
`--allow-plaintext` is passed deliberately.

## Signing key custody

`AIGUARD_SIGNING_KEY_FILE` reads the key from a file, taking precedence over
`AIGUARD_SIGNING_KEY`. Prefer it: a secrets manager can project the key as a mount,
whereas an environment variable is readable by anything that can inspect the process.

Neither form is custody. Whoever reads the key can issue policy for every client, so an
HSM- or KMS-backed signer remains the highest-value hardening step for this service.

## Production topology

Compose is a **local development and evaluation** deployment. It is not production. A
production topology needs, at minimum:

- **TLS termination and network authentication** in a reverse proxy (nginx, Caddy,
  Envoy) in front of the control plane, with the service itself never published
  beyond the proxy's network. The agent should then use an `https://` URL.
- **A secrets manager** (Vault, AWS/GCP secret manager, SOPS-encrypted config) for
  `AIGUARD_SIGNING_KEY`, `AIGUARD_BOOTSTRAP_TOKEN`, and `POSTGRES_PASSWORD`. The `.env`
  file used here is a local convenience, not a secrets mechanism.
- **Signing key custody in an HSM or KMS.** A file-based Ed25519 key is the weakest
  link in the current design: whoever reads it can issue policy for every client.
- **Managed PostgreSQL** with backups, PITR, and TLS between the service and database.
- **Connection-level rate limiting and a WAF** at the proxy. The service rate-limits
  per credential, which is complementary rather than a substitute.
- **Log shipping** of the structured tracing output, including admin-action records and
  correlation ids, into your SIEM.
- **Migration review.** Migrations run automatically at startup; in production, gate
  them behind a reviewed deployment step and take a backup first.

## Not yet implemented

No web UI, no SSO for administrators, no SIEM connector, no device attestation, no
tamper-evident audit storage, no HSM/KMS signer, no automated key rotation, and no
approval workflow that would make `warn` decisions enforceable. These are future work
and are not represented as controls that exist.

Worked examples for a TLS reverse proxy, a secrets-projected signing key, and a
production-shaped Compose override are in [deploy/](deploy/). They are starting points
for review, not supported production artifacts.

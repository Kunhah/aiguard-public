# Production deployment notes

`compose.yaml` in the repository root is a **local evaluation** stack: it publishes on
`127.0.0.1` only and terminates no TLS. Do not expose it directly.

For anything beyond a single workstation, put the control plane behind a reverse proxy
that terminates TLS, and keep the service itself on an internal network with no
published port. `caddy.example` and `nginx.example` in this directory are starting
points, not drop-in configuration — review them against your own standards.

## Checklist before exposing the control plane

- [ ] TLS terminated at the proxy with a certificate your agents trust.
- [ ] The `control-plane` service has **no** `ports:` entry; only the proxy is published.
- [ ] `AIGUARD_SIGNING_KEY_FILE` points at a secrets-manager-projected file, rather than
      passing the key through the environment.
- [ ] `POSTGRES_PASSWORD` and `AIGUARD_BOOTSTRAP_TOKEN` come from the secrets manager.
- [ ] The bootstrap token has been used once to create a named admin token, then stored
      offline as a recovery credential.
- [ ] Connection-level rate limiting configured at the proxy. The service rate-limits
      per credential, which is complementary, not a substitute.
- [ ] Request logs and the service's structured tracing output ship to your SIEM,
      including `correlation_id` and admin-action records.
- [ ] Database backups and PITR configured; TLS between service and database.
- [ ] Migrations gated behind a reviewed deployment step with a backup taken first.
- [ ] Agents pin the signing public key through configuration management — never by
      fetching it from the service they are about to trust.

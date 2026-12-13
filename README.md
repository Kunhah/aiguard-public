# aiguard

`aiguard` is a local, deterministic security decision point for Claude Code hooks. A
policy binds one Claude Code session to one canonical repository root, and the binary
never asks a model to make a security decision. It is a prototype with a working
managed control plane — not a complete DLP, sandbox, or endpoint security product.

Read [LIMITATIONS.md](LIMITATIONS.md) before trusting any of it: it states exactly
which controls are enforced, which are advisory, and which are only observable.

## What is enforced

- **Repository boundary** on `Read`/`Write`/`Edit` and on recognized MCP path fields.
  Existing symlinks, dangling symlinks, symlinked parent directories, `..` traversal,
  and interior NUL bytes are all refused.
- **Protected paths** by glob, plus any `.env*` component at any depth.
- **Destructive shell patterns**, and shell commands that cannot be statically
  analyzed (`eval`, `$(...)`, backticks, decode-and-pipe, `sh -c`). Commands are never
  executed by `aiguard`.
- **Git remote boundaries**: inline remote URLs must match a policy host allowlist,
  new remotes and submodules are refused by default, and `git config --global` is
  blocked. Ordinary local git work is untouched.
- **Fail-closed defaults** for unknown events, unknown tools, malformed JSON, invalid
  policy, and MCP requests carrying a path in a field this policy cannot interpret.
- **Managed policy integrity**: an Ed25519 signature verified against a **locally
  pinned** public key, over an envelope binding repository, client, version, issue
  time, expiry, and a digest of the policy bytes. Re-verified on every hook invocation.
- **Local audit**: a decision that cannot be recorded does not proceed.

Production-capable commands (`kubectl`, `psql`, `aws`, …) return `warn`. **`warn` is
advisory** — it is reported and audited, and the action still proceeds.

## Run

```sh
cargo test                # 109 agent tests
cargo clippy --all-targets -- -D warnings
./scripts/demo.sh         # local, unsigned policy
```

The demo is self-contained and prints each allow/block decision. It writes
`.aiguard/demo-audit.jsonl`, which contains no prompt, credential, command, path, or
source content.

For the full managed flow — signed policy, pinned keys, cross-client isolation,
tamper and rollback rejection, audit forwarding — start the control plane and run:

```sh
docker compose up --build -d
./scripts/demo-managed.sh
```

## Claude Code setup

Build the binary, put it on `PATH`, and adapt
[examples/claude-settings.json](examples/claude-settings.json) into the relevant
Claude Code settings file. Use absolute paths. `--enforce-exit-code` returns exit
status 2 for a blocked event so Claude Code stops the hook; the JSON response also
carries a hook-specific allow/deny result for compatible runtimes.

Two policy sources, and exactly one must be given:

```sh
# Development: an unsigned local file.
aiguard hook --policy policies/hospital-a.yaml

# Managed: a signed cache, re-verified against pinned keys on every invocation.
aiguard hook --managed-policy /etc/aiguard/policy.signed.json \
             --signing-key /etc/aiguard/pinned-keys.txt \
             --max-policy-age 86400
```

Validate a local policy before use:

```sh
cargo run -- validate --policy policies/hospital-a.yaml
```

Policies are deliberately strict YAML with unknown fields rejected. `repository.root`
is resolved relative to the policy file and canonicalized; an unavailable or invalid
policy makes the hook command fail, which is why it should be deployed with
`--enforce-exit-code`. `cross_client_identifiers` is an optional, policy-owned word
list — a demonstration aid, not semantic data classification.

## Architecture

```
                    pinned public keys (out of band)
                                 |
control plane --- signed envelope + policy ---> verified cache
                                 |
stdin JSON -> strict policy loader -> deterministic engine -> JSON decision
                                 |                                |
                        local JSONL audit (blocking)      bounded queue (telemetry)
                                                                  |
                                                       aiguard forward -> control plane
```

Recognized events are `UserPromptSubmit` and `PreToolUse` for `Read`, `Write`, `Edit`,
`Bash`, and MCP-named tools. Detection covers AWS-style keys, `sk_`/`pk_` keys, PEM
headers, database URLs, high-entropy secret assignments, checksum-valid CPF/CNPJ, and
Luhn-valid card numbers — in those documented literal forms only.

## Managed self-hosted control plane

A Dockerized control plane supplies versioned, signed policies, repository-scoped agent
tokens with revocation and expiry, immutable policy history, and privacy-preserving
audit ingestion with pagination. It does not weaken local enforcement: the hook decides
from its verified cache and never calls the network during a tool call.

Audit forwarding carries metadata only — timestamp, client, repository, tool, rule,
action, and a SHA-256 of the raw event — and **never blocks a protected action**.
Delivery is paced by a persisted exponential backoff; `aiguard queue-status` reports
queue depth, consecutive failures, and the remaining backoff window.

See [CONTROL_PLANE.md](CONTROL_PLANE.md) for deployment, key pinning, rotation, and
the production topology this Compose file deliberately is not.

## Documents

- [THREAT_MODEL.md](THREAT_MODEL.md) — assets, trust assumptions, threats, residual risk
- [LIMITATIONS.md](LIMITATIONS.md) — enforced vs. advisory vs. observable, and gaps
- [CONTROL_PLANE.md](CONTROL_PLANE.md) — API, deployment, key custody
- [deploy/](deploy/) — TLS reverse proxy, secrets, and production-shaped examples

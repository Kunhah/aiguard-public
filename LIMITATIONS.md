# Limitations

This file is the authoritative list of what `aiguard` does **not** do. Where a control
is partial, it is described as partial. Nothing here should be read as a promise.

## What is actually enforced

An enforced control blocks the action: the hook exits non-zero with
`--enforce-exit-code` and returns a `deny` permission decision.

| Control | Enforced |
| --- | --- |
| Repository boundary for `Read`/`Write`/`Edit`, including existing symlinks, dangling symlinks, symlinked parents, traversal, and NUL bytes | yes |
| Protected-path globs and any `.env*` component | yes |
| Destructive shell patterns | yes |
| Shell commands that cannot be statically analyzed (substitution, `eval`, decode-and-pipe, `sh -c`) | yes |
| Git inline remote URLs against a policy host allowlist, and `remote add` / `submodule add` | yes |
| `git config --global` / `--system` | yes |
| Shell arguments naming sensitive or out-of-repository paths | yes, best-effort (see below) |
| Repository boundary for **recognized** MCP path fields | yes |
| MCP requests carrying a path in an **unrecognized** field | yes — refused, because it cannot be bounded |
| Documented secret/identifier patterns in prompts and MCP payloads | yes, for the documented forms only |
| Unknown hook events, unknown tools, malformed JSON, invalid policy | yes — fail closed |
| Managed policy: pinned-key signature, repository/client binding, digest, monotonic version, expiry, maximum cache age | yes |
| Local audit write failure | yes — an unrecorded decision does not proceed |

## What is advisory, not enforced

- **`warn` decisions**, including every `production_commands: require-approval` match.
  They are reported in the hook output and audited, and the hook still returns
  `allow`. They become enforceable only with a managed approval workflow. If you need
  production commands blocked, that is a policy change, not a warning.
- **`cross_client_identifiers`** is a literal, case-insensitive substring match on a
  policy-owned word list. It is a demonstration aid, not data classification, and it
  is trivially evaded by rephrasing.

## What is observable only

- Forwarded audit metadata. Forwarding is telemetry and **never blocks a protected
  action**. If the queue cannot be written, the hook prints a warning to stderr and
  proceeds, because the authoritative local audit record has already been written.
  Monitor `aiguard queue-status` for depth and the oldest pending record; a queue that
  stops draining means telemetry loss, not enforcement loss.
- Queue overflow drops the oldest records and reports how many were dropped.
- Delivery failures are paced by a persisted exponential backoff (default 60 s doubling
  to a 3600 s cap, plus a small per-queue offset so a fleet does not retry in lockstep).
  `aiguard queue-status` reports `consecutive_failures` and `backoff_remaining_secs`.
  A corrupt backoff sidecar fails *open* — retry pacing must never wedge telemetry.

## Known gaps and bypasses

- **The hook is not a reference monitor.** A direct terminal, another agent, an
  invocation with hooks disabled, a removed hook configuration, or any process outside
  Claude Code bypasses `aiguard` entirely. Only endpoint management can address this.
- **Local administrators are out of scope.** A user who can edit the binary, the
  pinned key file, the policy cache, or the audit log can defeat every local control.
  Signature verification protects against a hostile *network or control plane*, not
  against the machine's own owner.
- **Git checks read the command text only.** `aiguard` never runs git and never reads
  repository state, so it sees inline URLs but not what `origin` currently points at.
  A remote repointed outside this hook's view is not detected. Host matching is exact
  or subdomain, never substring.
- **Shell handling is heuristic.** `shell_path_escape` inspects quote-aware tokens. It
  does not expand variables, globs, aliases, or functions, and it does not model every
  shell dialect. It cannot prove a command is safe; it recognizes documented dangerous
  shapes and refuses shapes it cannot read.
- **Detection covers documented forms only.** Encoded, split, or obfuscated secrets are
  not decoded or reassembled. This is pinned by a test so the boundary stays visible.
- **Time-of-check/time-of-use races remain.** Paths are canonicalized before the tool
  runs, not held open. A path swapped between the check and the tool's own open call
  can still escape. Only OS sandboxing or file-descriptor-based operations close this.
- **Audit hashes are not anonymity.** A SHA-256 of a small, guessable input can be
  confirmed by brute force. Treat the log as sensitive and apply retention controls.
  JSONL is append-oriented, not tamper-evident.
- **Rollback protection is local.** The monotonic version check compares against the
  installed cache. A local administrator who deletes the cache can accept an older
  (still validly signed, still unexpired) policy. Server-side revocation plus a short
  policy TTL bounds this; `--min-policy-version` pins it explicitly where an operator
  can distribute that value.
- **Rate limiting is per credential, in process.** It bounds token abuse and
  brute-force guessing, but it is per-instance state: several replicas each enforce
  their own budget. Connection-level and address-level limiting belong in the reverse
  proxy — see `deploy/`.
- **The YAML parser is unmaintained.** Policy parsing depends on `unsafe-libyaml`
  (RUSTSEC-2024-0449). `deny.toml` holds a temporary exception until the parser
  is replaced.
- **Compose is not a production deployment.** See `CONTROL_PLANE.md` and `deploy/`.

## Still missing for an enterprise product

Managed Claude Code settings, endpoint management and device attestation, OS-level
sandboxing, binary integrity verification, an authenticated approval workflow that
makes `warn` enforceable, SSO for administrators, SIEM integration, tamper-evident
audit storage, HSM/KMS custody of the signing key, richer shell and MCP parsers,
coverage across Claude Code versions, and an incident/exception process.

The signing key is the highest-value remaining gap: it is a file or environment value,
and whoever reads it can issue policy for every client. `AIGUARD_SIGNING_KEY_FILE`
allows a secrets manager to project it as a mount, which is an improvement over an
environment variable but is not custody.

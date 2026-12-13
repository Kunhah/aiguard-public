# Threat model

## Assets and boundary

The protected assets are client source, environment files, keys, database exports, and
sensitive prompt content. `aiguard` is a **local decision point**, not a reference
monitor: it makes a deterministic decision before a supported Claude Code hook
proceeds. Its enforcement boundary is the canonical repository root named in the
active policy.

Everything crossing into the process is treated as hostile input: hook JSON, policy
YAML, the signed policy cache, the pinned key file, the audit queue, control-plane
responses, and repository contents.

No LLM participates in any security decision. Every control is deterministic and
independently testable.

## Trust assumptions

| Component | Trusted? |
| --- | --- |
| Locally pinned Ed25519 public keys | **Yes** — the root of trust |
| The machine's operating system and local administrator | Yes, necessarily |
| The control plane's *identity* | Only insofar as it holds a pinned signing key |
| The control-plane response body | **No** — verified against pinned keys before use |
| A signing key offered inside a policy response | **No** — never trusted |
| Hook input, repository contents, MCP payloads | No |
| The policy cache and audit queue on disk | No — re-verified/re-parsed defensively |

## Threats and treatment

### Malicious or compromised control plane, or a network attacker

A response can be replaced wholesale. Treatment: the signature must verify against a
key pinned on the agent out of band, and the signed envelope binds the repository,
client, version, issue time, expiry, and a digest of the policy bytes. A response
cannot substitute its own key, retarget a policy at another repository, alter the
policy body, replay an older version, or hand over an indefinitely valid policy.

Residual: an attacker who obtains the control plane's *private* signing key can issue
policy at will. Key custody is the operator's responsibility; rotation is supported by
pinning more than one key.

### Cross-client data movement

Each policy binds one session to one repository root. Agent tokens are scoped
server-side to named repositories, so one client's credential cannot fetch or report on
another client's repository. Prompt-level cross-client matching is a word list and is
advisory only (see `LIMITATIONS.md`).

### Path traversal, symlinks, and races

Existing paths are canonicalized before the boundary check. A symlink at the final
component is always resolved, so a **dangling** symlink is refused rather than treated
as a creatable file — this closes a write-through-symlink escape. Paths with interior
NUL bytes are refused. A time-of-check/time-of-use race remains and is not claimed to
be closed.

### Stale, rolled-back, or tampered policy

The hook re-verifies the signed cache on **every invocation**, so editing the cache has
no effect other than failing closed. Expiry and a maximum cache age bound offline use.
Version monotonicity refuses rollback. Because the control plane re-signs at fetch time
with a short TTL, a revoked or superseded policy stops being renewed and ages out.

### Hostile repository content and prompt injection

Repository content can influence agent behavior but cannot change a correct hook
decision, because no model participates in the decision. It may still exploit parser or
filesystem bugs; run the binary with least privilege. A prompt can still persuade a
*human* to disable protections — an organizational control, not a technical one.

### Code exfiltration through git

Git can move an entire repository across a trust boundary without touching a path that
any filesystem check would flag, because a remote URL is not a path. Inline remote URLs
are matched against a policy host allowlist (exact or subdomain, never substring), new
remotes and submodules are refused by default, `git config --global`/`--system` is
blocked, and a URL naming another configured client is refused.

Residual: the command text is all that is inspected. `aiguard` never executes git and
never reads `.git/config`, so an already-repointed `origin` is invisible to it.

### Shell and MCP evasion

Commands are never executed by `aiguard`. Static analysis is conservative: constructs
that defeat analysis are refused rather than allowed. MCP requests are boundary-checked
on recognized path fields and refused when they carry a path in a field this policy
cannot interpret. Evasion via variable expansion or novel MCP shapes remains possible
and is documented.

### Audit integrity and privacy

Only metadata leaves the machine: timestamp, client, repository, tool, rule, action,
and a SHA-256 of the raw event. Content is never forwarded, and the control plane has
no route that returns a raw payload because it stores none. Forwarding failure is
observable but never blocks a protected action; a failure to write the **local** audit
record does block.

Residual: hashes of small guessable inputs are brute-forceable, and JSONL is not
tamper-evident.

### Developers removing or disabling the hook

Out of scope for this prototype and not addressed by any control here. It requires
managed Claude Code settings, endpoint management, binary integrity checks, and central
attestation.

## Threat-model deltas in this increment

- Added: hostile control plane and network attacker are now explicitly in scope and
  addressed, where previously the signing key was accepted from the response itself.
- Added: cross-client access via a shared agent token is now addressed by server-side
  scoping.
- Added: dangling-symlink write escape and NUL-byte paths are now addressed.
- Added: unrecognized MCP path-bearing fields now fail closed rather than passing.
- Added: git-based exfiltration through inline remote URLs, new remotes, and
  out-of-repository git config is now treated.
- Added: credential brute-force and per-token abuse against the control plane are now
  rate-limited in process, before any database work.
- Removed: the `redact` action, which the API accepted but nothing could emit. Claiming
  a capability the engine cannot produce is the kind of overstatement this project
  exists to avoid.
- Unchanged: local administrator, hook removal, TOCTOU races, and obfuscated secrets
  remain out of scope or partially treated, and are stated as such.

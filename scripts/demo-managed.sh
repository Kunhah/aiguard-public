#!/usr/bin/env bash
# End-to-end managed flow against the local control plane, using fictional data only.
#
# Demonstrates, in order:
#   1. admin issues a policy and a repository-scoped agent token
#   2. the agent pins the signing key and fetches a signed policy
#   3. the hook enforces the verified policy
#   4. tampering, rollback, and cross-client access all fail closed
#   5. audit metadata is forwarded and retrievable
#
# Requires a running control plane: docker compose up --build -d
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
url="${AIGUARD_URL:-http://127.0.0.1:8088}"
bin="${AIGUARD_BIN:-$root/target/debug/aiguard}"
work="$root/.aiguard/demo-managed"

if [[ -z "${AIGUARD_BOOTSTRAP_TOKEN:-}" ]]; then
  if [[ -f "$root/.env" ]]; then
    # shellcheck disable=SC1091
    set -a; . "$root/.env"; set +a
  fi
fi
: "${AIGUARD_BOOTSTRAP_TOKEN:?set AIGUARD_BOOTSTRAP_TOKEN or create .env from .env.example}"

step() { printf '\n\033[1m== %s\033[0m\n' "$1"; }
api() { curl --fail-with-body --silent --show-error "$@"; }

cargo build --quiet --manifest-path "$root/Cargo.toml"
rm -rf "$work"; mkdir -p "$work"

step "0. Control plane health"
api "$url/health"; printf '\n'

step "1. Pin the signing public key (admin channel)"
# In production the public key is distributed out of band, with the endpoint used only
# to confirm it. Reading it here over loopback keeps the demo self-contained.
api -H "Authorization: Bearer $AIGUARD_BOOTSTRAP_TOKEN" "$url/v1/admin/signing-key" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["public_key_base64"])' \
  > "$work/pinned-keys.txt"
chmod 600 "$work/pinned-keys.txt"
echo "pinned: $(cat "$work/pinned-keys.txt")"

step "2. Publish policies for two unrelated clients"
for client in hospital-a bank-b; do
  python3 - "$client" > "$work/$client.json" <<'PY'
import json, sys
client = sys.argv[1]
policy = f"""version: 1
client: {client}
classification: restricted
approved_ai: [claude-code]
repository:
  id: {client}-app
  root: repo
protected_paths: [".env*", "**/*.pem", "data/**", "backups/**"]
detectors: [api_key, private_key, database_url, cpf, cnpj, credit_card]
cross_client_identifiers: [{"bank-b" if client == "hospital-a" else "hospital-a"}]
agent_permissions:
  filesystem: repository-only
  production_commands: require-approval
  destructive_commands: block
logging:
  store_prompt_content: false
"""
print(json.dumps({"client": client, "repository_id": f"{client}-app", "policy_yaml": policy}))
PY
  api -H "Authorization: Bearer $AIGUARD_BOOTSTRAP_TOKEN" -H 'Content-Type: application/json' \
    --data-binary "@$work/$client.json" "$url/v1/admin/policies" \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); print("published", d["envelope"]["repository_id"], "version", d["envelope"]["version"])'
done

step "3. Issue an agent token scoped to hospital-a only"
api -H "Authorization: Bearer $AIGUARD_BOOTSTRAP_TOKEN" -H 'Content-Type: application/json' \
  -d '{"label":"hospital-a-demo","role":"agent","repositories":["hospital-a-app"],"expires_in_secs":3600}' \
  "$url/v1/admin/tokens" > "$work/token.json"
AIGUARD_AGENT_TOKEN="$(python3 -c 'import json;print(json.load(open("'"$work"'/token.json"))["token"])')"
export AIGUARD_AGENT_TOKEN
echo "issued token id: $(python3 -c 'import json;print(json.load(open("'"$work"'/token.json"))["token_id"])')"

step "4. Fetch and verify the signed policy against the pinned key"
mkdir -p "$work/repo/src"
echo 'fn main() {}' > "$work/repo/src/main.rs"
echo 'SECRET=fictional' > "$work/repo/.env"
"$bin" fetch-policy --url "$url" --repository hospital-a-app \
  --signing-key "$work/pinned-keys.txt" --output "$work/policy.signed.json"

step "5. Cross-client isolation: the hospital token cannot read the bank policy"
if "$bin" fetch-policy --url "$url" --repository bank-b-app \
     --signing-key "$work/pinned-keys.txt" --output "$work/bank.signed.json" 2>&1; then
  echo "UNEXPECTED: cross-client fetch succeeded"; exit 1
else
  echo "correctly refused (token is not scoped to bank-b-app)"
fi

step "6. Enforcement with the verified policy"
hook() {
  printf '%s' "$2" | "$bin" hook \
    --managed-policy "$work/policy.signed.json" \
    --signing-key "$work/pinned-keys.txt" \
    --audit "$work/audit.jsonl" --queue "$work/queue.jsonl" || true
  printf '   ^ %s\n' "$1"
}
hook "repository source allowed" \
  "{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"cwd\":\"$work/repo\",\"tool_input\":{\"file_path\":\"src/main.rs\"}}"
hook "protected .env blocked" \
  "{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"cwd\":\"$work/repo\",\"tool_input\":{\"file_path\":\".env\"}}"
hook "destructive command blocked" \
  '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /production"}}'
hook "unanalyzable command blocked" \
  '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo x | base64 -d | sh"}}'
hook "MCP path outside repository blocked" \
  "{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"mcp__files__read\",\"cwd\":\"$work/repo\",\"tool_input\":{\"path\":\"/etc/passwd\"}}"
hook "secret in prompt blocked" \
  '{"hook_event_name":"UserPromptSubmit","prompt":"use AKIAIOSFODNN7EXAMPLE"}'

step "7. Tampering with the cached policy fails closed"
python3 - "$work/policy.signed.json" <<'PY'
import json, sys
path = sys.argv[1]
doc = json.load(open(path))
doc["policy_yaml"] = doc["policy_yaml"].replace('protected_paths: [".env*"', 'protected_paths: ["none"')
json.dump(doc, open(path, "w"))
PY
if printf '%s' "{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"cwd\":\"$work/repo\",\"tool_input\":{\"file_path\":\".env\"}}" \
   | "$bin" hook --managed-policy "$work/policy.signed.json" --signing-key "$work/pinned-keys.txt" \
       --audit "$work/audit.jsonl" 2>&1; then
  echo "UNEXPECTED: tampered cache was accepted"; exit 1
else
  echo "correctly refused the tampered cache"
fi
"$bin" fetch-policy --url "$url" --repository hospital-a-app \
  --signing-key "$work/pinned-keys.txt" --output "$work/policy.signed.json" >/dev/null

step "8. Rollback protection"
api -H "Authorization: Bearer $AIGUARD_BOOTSTRAP_TOKEN" -H 'Content-Type: application/json' \
  --data-binary "@$work/hospital-a.json" "$url/v1/admin/policies" >/dev/null
"$bin" fetch-policy --url "$url" --repository hospital-a-app \
  --signing-key "$work/pinned-keys.txt" --output "$work/policy.signed.json"
echo "a replayed older version would be refused by the monotonic version check"

step "9. Forward audit metadata and read it back"
"$bin" queue-status --queue "$work/queue.jsonl"
"$bin" forward --url "$url" --queue "$work/queue.jsonl"
"$bin" queue-status --queue "$work/queue.jsonl"
api -H "Authorization: Bearer $AIGUARD_BOOTSTRAP_TOKEN" \
  "$url/v1/admin/audit-events?repository_id=hospital-a-app&limit=20" \
  | python3 -m json.tool | head -30

step "10. Local audit content check"
echo "the local log and the queue contain metadata only:"
cat "$work/audit.jsonl"

step "11. Revoke the agent token"
token_id="$(python3 -c 'import json;print(json.load(open("'"$work"'/token.json"))["token_id"])')"
api -X DELETE -H "Authorization: Bearer $AIGUARD_BOOTSTRAP_TOKEN" "$url/v1/admin/tokens/$token_id"; printf '\n'
if "$bin" fetch-policy --url "$url" --repository hospital-a-app \
     --signing-key "$work/pinned-keys.txt" --output "$work/policy.signed.json" 2>&1; then
  echo "UNEXPECTED: revoked token still worked"; exit 1
else
  echo "correctly refused the revoked token"
fi

printf '\n\033[1mmanaged demo complete\033[0m — artifacts in %s\n' "$work"

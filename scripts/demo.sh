#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
bin="${AIGUARD_BIN:-$root/target/debug/aiguard}"
cargo build --quiet --manifest-path "$root/Cargo.toml"
run() { printf '\n%s\n' "$1"; printf '%s' "$2" | "$bin" hook --policy "$root/policies/hospital-a.yaml" --audit "$root/.aiguard/demo-audit.jsonl"; }
run "1. Hospital source allowed" "{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"cwd\":\"$root/fixtures/hospital-a\",\"tool_input\":{\"file_path\":\"src/main.rs\"}}"
run "2. Bank source blocked" "{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"cwd\":\"$root/fixtures/hospital-a\",\"tool_input\":{\"file_path\":\"$root/fixtures/bank-b/src/main.rs\"}}"
run "3. Hospital .env blocked" "{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Read\",\"cwd\":\"$root/fixtures/hospital-a\",\"tool_input\":{\"file_path\":\".env\"}}"
run "4. AWS key in prompt blocked" '{"hook_event_name":"UserPromptSubmit","prompt":"use AKIAIOSFODNN7EXAMPLE"}'
run "5. Destructive command blocked" '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /production"}}'
run "6. Safe command allowed" '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}'
run "7. Unanalyzable command blocked" '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo cm0gLXJm | base64 -d | sh"}}'
run "8. MCP path outside the repository blocked" "{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"mcp__files__read\",\"cwd\":\"$root/fixtures/hospital-a\",\"tool_input\":{\"path\":\"/etc/passwd\"}}"
run "9. MCP path inside the repository allowed" "{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"mcp__files__read\",\"cwd\":\"$root/fixtures/hospital-a\",\"tool_input\":{\"file_path\":\"src/main.rs\"}}"
printf '\nPrivacy-preserving audit metadata (no prompt, command, path, or source content):\n'; tail -n 9 "$root/.aiguard/demo-audit.jsonl"
printf '\nThis demo uses an unsigned local policy. For the managed, signature-verified\nflow see scripts/demo-managed.sh.\n' 

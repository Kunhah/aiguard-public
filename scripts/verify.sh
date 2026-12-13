#!/usr/bin/env bash
# The local gate. CI runs the same script, so a pass here predicts a pass there.
set -euo pipefail
cd "$(dirname "$0")/.."

quick=false
[[ "${1:-}" == "--quick" ]] && quick=true

step() { printf '\n== %s\n' "$1"; }

step "Format"
cargo fmt --check
(cd control-plane && cargo fmt --check)

step "Lint"
cargo clippy --all-targets -- -D warnings
(cd control-plane && cargo clippy --all-targets -- -D warnings)

if [[ "$quick" == true ]]; then
  printf '\nquick checks passed; tests were skipped\n'
  exit 0
fi

step "Tests"
cargo test
(cd control-plane && cargo test)

step "Dependency audit"
if command -v cargo-deny >/dev/null 2>&1; then
  cargo deny check advisories
  (cd control-plane && cargo deny check advisories)
elif [[ "${CI:-}" == "true" ]]; then
  echo "cargo-deny is required in CI" >&2
  exit 1
else
  echo "skipped: cargo-deny is not installed"
fi

printf '\nall checks passed\n'

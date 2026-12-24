#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR:?}"' EXIT

# state <expected state> <expected exit> <plan> <run> <tries>...
state() {
  local want="$1" code="$2" got=0
  shift 2
  : > "$TMP_DIR/output"
  GITHUB_OUTPUT="$TMP_DIR/output" bash "$ROOT/scripts/mac_main_state.sh" "$@" > "$TMP_DIR/out" || got=$?
  if [[ "$got" != "$code" ]] || ! grep -qxF "state=$want" "$TMP_DIR/output"; then
    echo "test_mac_main_state: $*: exit $got, $(cat "$TMP_DIR/output"); want $code, $want" >&2
    exit 1
  fi
}
state already 0 success false skipped skipped skipped skipped
state passed 0 success true success skipped skipped skipped
state passed 0 success true abandoned abandoned success skipped
state no-runner 1 success true abandoned abandoned abandoned abandoned
state failed 1 success true failure skipped skipped skipped
state failed 1 success true abandoned failure skipped skipped
state failed 1 success true cancelled skipped skipped skipped
# Never a pass without a Mac result or an explicit earlier one.
state failed 1 success true skipped skipped skipped skipped
state failed 1 success unknown skipped skipped skipped skipped
state failed 1 failure unknown skipped skipped skipped skipped
state failed 1 failure false skipped skipped skipped skipped

echo "mac_main_state tests passed"

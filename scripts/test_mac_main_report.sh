#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPORT="$ROOT/scripts/mac_main_report.sh"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR:?}"' EXIT

fail() {
  echo "test_mac_main_report: $*" >&2
  exit 1
}

# state <expected state> <expected exit> <plan> <run> <tries>...
state() {
  local want="$1" code="$2" got=0
  shift 2
  : > "$TMP_DIR/output"
  GITHUB_OUTPUT="$TMP_DIR/output" bash "$REPORT" state "$@" > "$TMP_DIR/out" || got=$?
  [[ "$got" == "$code" ]] || fail "$*: exit $got, want $code"
  grep -qxF "state=$want" "$TMP_DIR/output" || fail "$*: $(cat "$TMP_DIR/output"), want $want"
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

# --- issue: a history of three commits and a side commit, and a recording gh.
repo="$TMP_DIR/repo"
git init -q "$repo"
git -C "$repo" config user.email "mac-main-test@example.invalid"
git -C "$repo" config user.name "Mac Main Test"
for name in one two three; do
  git -C "$repo" commit -q --allow-empty -m "$name"
done
one="$(git -C "$repo" rev-parse HEAD~2)"
two="$(git -C "$repo" rev-parse HEAD~1)"
three="$(git -C "$repo" rev-parse HEAD)"
mkdir "$TMP_DIR/bin"
cat > "$TMP_DIR/bin/gh" <<'GH'
#!/usr/bin/env bash
set -euo pipefail
filter=""
previous=""
for arg in "$@"; do
  [[ "$previous" != --jq ]] || filter="$arg"
  previous="$arg"
done
case "$*" in
  "api -X GET repos/o/r/issues "*) jq "$filter" "$FIXTURES/open.json" ;;
  *"repos/o/r/issues/7/comments"*) jq -r "$filter" "$FIXTURES/comments.json" ;;
  *"repos/o/r/issues/7 "*) jq -r "$filter" "$FIXTURES/issue.json" ;;
  *) printf '%s\n' "$*" >> "$FIXTURES/writes" ;;
esac
GH
chmod +x "$TMP_DIR/bin/gh"
export PATH="$TMP_DIR/bin:$PATH" FIXTURES="$TMP_DIR" GITHUB_REPOSITORY=o/r

failed_at() { printf 'The macOS tests failed on main at %s.\n\nRun: u\n' "$1"; }
# open_issue <failing commit in the body> [failing commit in a comment]
open_issue() {
  printf '[{"number":7}]\n' > "$TMP_DIR/open.json"
  jq -n --arg body "$(failed_at "$1")" '{body: $body}' > "$TMP_DIR/issue.json"
  jq -n --arg bot "${2:+$(failed_at "$2")}" --arg person "$(failed_at 0000000000000000000000000000000000000000)" \
    '[{user: {login: "github-actions[bot]"}, body: $bot}, {user: {login: "someone"}, body: $person}]' > "$TMP_DIR/comments.json"
}
issue() {
  : > "$TMP_DIR/writes"
  (cd "$repo" && bash "$REPORT" issue "$1" "$2" https://example.invalid/run) > "$TMP_DIR/out"
}
wrote() { grep -qF -- "$1" "$TMP_DIR/writes" || fail "no '$1' in: $(cat "$TMP_DIR/writes" "$TMP_DIR/out")"; }
quiet() { [[ ! -s "$TMP_DIR/writes" ]] || fail "unexpected write: $(cat "$TMP_DIR/writes")"; }

printf '[]\n' > "$TMP_DIR/open.json"
issue failure "$two"
wrote "issue create --repo o/r --label mac-main-red --title macOS tests failed on main at ${two:0:10}"
wrote "The macOS tests failed on main at $two."
issue success "$two"
quiet
open_issue "$one"
issue failure "$two"
wrote "issue comment 7"
issue success "$two"
wrote "issue close 7"
# A green run of an older commit never closes a newer failure.
open_issue "$two"
issue success "$one"
quiet
open_issue "$one" "$three"
issue success "$two"
quiet
issue success "$three"
wrote "issue close 7"
issue cancelled "$three"
quiet

echo "mac_main_report tests passed"

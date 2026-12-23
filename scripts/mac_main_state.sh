#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage: mac_main_state.sh <plan result> <run> <try result>...

Reduces the job results of .github/workflows/mac-main.yml to one state, printed
and written to $GITHUB_OUTPUT: already (the queue ran the Mac on this commit),
passed, no-runner (GitHub had no Mac for any try) or failed. Exits 1 on
no-runner and failed.
USAGE
}

[[ $# -ge 3 ]] || { usage >&2; exit 2; }
plan="$1"
run="$2"
shift 2
# The try that decides is the last one that started.
last=""
for try in "$@"; do
  [[ "$try" == skipped ]] || last="$try"
done
state=failed
if [[ "$plan" == success && "$run" == false && -z "$last" ]]; then
  state=already
elif [[ "$plan" == success && "$run" == true ]]; then
  case "$last" in
    success) state=passed ;;
    abandoned) state=no-runner ;;
  esac
fi
echo "state=$state" | tee -a "${GITHUB_OUTPUT:-/dev/null}"
case "$state" in
  already | passed) ;;
  no-runner)
    echo "::error::GitHub had no hosted Mac for any of the $# tries; this commit has no macOS result yet"
    exit 1
    ;;
  *)
    echo "::error::macOS tests did not pass (plan: $plan, tries: $*)"
    exit 1
    ;;
esac

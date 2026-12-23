#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage: mac_main_report.sh state <plan result> <run> <try result>...
       mac_main_report.sh issue <verdict result> <sha> <run url>

Helpers of .github/workflows/mac-main.yml.

state  Reduces the job results to one state, printed and written to
       $GITHUB_OUTPUT: already (the queue ran the Mac on this commit), passed,
       no-runner (GitHub had no Mac for any try) or failed. Exits 1 on
       no-runner and failed.

issue  Keeps at most one open issue labelled mac-main-red. A failed verdict
       opens it, or adds a comment. A successful one closes it when <sha>
       contains the last commit the issue names, so an older green run that
       ends late cannot close a newer failure. Reads the checked-out history.
USAGE
}

LABEL=mac-main-red
REPO="${GITHUB_REPOSITORY:-ottto-ai/ottto}"

state() {
  local plan="$1" run="$2" result=failed try last=""
  shift 2
  # The try that decides is the last one that started.
  for try in "$@"; do
    [[ "$try" == skipped ]] || last="$try"
  done
  if [[ "$plan" == success && "$run" == false && -z "$last" ]]; then
    result=already
  elif [[ "$plan" == success && "$run" == true ]]; then
    case "$last" in
      success) result=passed ;;
      abandoned) result=no-runner ;;
    esac
  fi
  echo "state=$result" | tee -a "${GITHUB_OUTPUT:-/dev/null}"
  case "$result" in
    already | passed) ;;
    no-runner)
      echo "::error::GitHub had no hosted Mac for any of the $# tries; this commit has no macOS result yet"
      return 1
      ;;
    *)
      echo "::error::macOS tests did not pass (plan: $plan, tries: $*)"
      return 1
      ;;
  esac
}

issue() {
  local verdict="$1" sha="$2" url="$3" open number body named
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo "bad sha" >&2; exit 2; }
  # The list API, not search: search lags behind a just-opened issue.
  open="$(gh api -X GET "repos/$REPO/issues" -f state=open -f labels="$LABEL" -f per_page=1 \
    --jq '.[0] // empty | {number}')"
  number="$(jq -r '.number // empty' <<<"${open:-null}")"
  body="$(printf 'The macOS tests failed on main at %s.\n\nRun: %s\n\nThese tests run after the merge, so main already has the change. Fix or revert it: no release can be made from this commit. The next green run that contains it closes this issue.' "$sha" "$url")"
  case "$verdict" in
    failure)
      if [[ -n "$number" ]]; then
        gh issue comment "$number" --repo "$REPO" --body "$body"
      else
        gh label create "$LABEL" --repo "$REPO" --force --color B60205 \
          --description "The macOS tests failed on main after a merge"
        gh issue create --repo "$REPO" --label "$LABEL" --title "macOS tests failed on main at ${sha:0:10}" --body "$body"
      fi
      ;;
    success)
      [[ -n "$number" ]] || { echo "no open issue"; return; }
      # Only this workflow's own posts name a failing commit.
      named="$(gh api --paginate "repos/$REPO/issues/$number/comments?per_page=100" \
        --jq '.[] | select(.user.login == "github-actions[bot]") | .body' |
        sed -n 's/^The macOS tests failed on main at \([0-9a-f]\{40\}\)\.$/\1/p')"
      named="$(gh api "repos/$REPO/issues/$number" --jq .body |
        sed -n 's/^The macOS tests failed on main at \([0-9a-f]\{40\}\)\.$/\1/p')
$named"
      while read -r failed; do
        [[ -n "$failed" ]] || continue
        if ! git merge-base --is-ancestor "$failed" "$sha"; then
          echo "issue #$number stays open: $sha does not contain $failed"
          return
        fi
      done <<<"$named"
      gh issue close "$number" --repo "$REPO" --comment "Green on macOS at $sha: $url"
      ;;
    *) echo "verdict is $verdict; nothing to report" ;;
  esac
}

case "${1:-}" in
  state) [[ $# -ge 4 ]] || { usage >&2; exit 2; }; shift; state "$@" ;;
  issue) [[ $# -eq 4 ]] || { usage >&2; exit 2; }; shift; issue "$@" ;;
  -h | --help) usage ;;
  *) usage >&2; exit 2 ;;
esac

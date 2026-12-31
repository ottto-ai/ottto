#!/usr/bin/env bash
set -euo pipefail

# Enqueue a pull request only after the Public CI (ci.yml) pull-request checks
# passed on the pull-request run for the PR's current head commit, then wait
# for the merge queue to merge it. The base branch must have a merge queue:
# The queue requires the "Rust contracts" aggregate, which is skipped on PRs.

# Required job name -> its workflow; every other check is informational. Only
# check runs of the named workflow count, so a same-named job elsewhere cannot
# stand in for (or block) a required job. Drafts run neither workflow; marking
# the PR ready starts both, so the Linux tests always run before the merge.
CI_WORKFLOW=".github/workflows/ci.yml"
LINUX_WORKFLOW=".github/workflows/linux-tests.yml"
REQUIRED_CHECKS="{\"Rust contracts\":\"$CI_WORKFLOW\",\"Public surface checks\":\"$CI_WORKFLOW\",\"Rust advisory audit\":\"$CI_WORKFLOW\",\"Dependency review\":\"$CI_WORKFLOW\",\"Rust tests (Linux)\":\"$LINUX_WORKFLOW\",\"Rust format (Linux)\":\"$LINUX_WORKFLOW\"}"
DEFAULT_INTERVAL=60
MIN_INTERVAL=60
# Two hours: a queued PR waits for its PR checks and then a full queue round
# (Mac slot wait plus the Mac job) inside one shared budget.
DEFAULT_TIMEOUT=7200
PR_FIELDS="id,state,isDraft,headRefOid,mergeable,baseRefName,headRefName,isCrossRepository,headRepository,headRepositoryOwner,title,body"
# Optional local list of extended regexes, one per line, that a PR title must
# not match (the title becomes the squash subject on the base branch).
TITLE_DENY_FILE="${OTTTO_PR_TITLE_DENY_FILE:-${XDG_CONFIG_HOME:-$HOME/.config}/ottto/pr-title-deny.ere}"
# The same kind of list for the PR description, matched line by line.
BODY_DENY_FILE="${OTTTO_PR_BODY_DENY_FILE:-${XDG_CONFIG_HOME:-$HOME/.config}/ottto/pr-body-deny.ere}"

EXIT_USAGE=2
EXIT_REFUSED=3
EXIT_RED=4
EXIT_HEAD_MOVED=5
EXIT_TIMEOUT=6
EXIT_GH=7
# Re-enqueues after a queue run GitHub never started (hosted-runner shortage).
MAX_NOT_ACQUIRED_REQUEUES=2
NOT_ACQUIRED="was not acquired by Runner"

usage() {
  cat <<'USAGE'
Usage: pr_merge_when_mac_green.sh [--repo <owner/name>] [--interval <seconds>]
                                  [--timeout <seconds>] <pr-number> [<pr-number>...]

Refuses at once unless the base branch has a merge queue. Marks the PR ready
for review if it is a draft, then waits until each pull-request check
  "Rust contracts"          (ci.yml; skipped on pull requests counts as passed)
  "Public surface checks"   (ci.yml, Linux)
  "Rust advisory audit"     (ci.yml, Linux)
  "Dependency review"       (ci.yml, Linux)
  "Rust tests (Linux)"      (linux-tests.yml)
  "Rust format (Linux)"     (linux-tests.yml)
completed with conclusion success. For each name only the newest check run of
that exact name counts, and only on a pull_request run of its workflow for this
PR and its current base branch on the PR's head commit. Other checks are
ignored. Once all six passed and the PR is
MERGEABLE it enqueues exactly <head-sha> with GitHub's enqueuePullRequest
mutation (expectedHeadOid; independent of the repository's auto-merge setting)
and waits until merged, removed from the queue, the head changes, or timeout.
When GitHub never started a queue job ("The job was not acquired by Runner",
a hosted-runner shortage, with no step run), the removal is not a test result:
the guard enqueues the same head again, at most twice per guard run, and only
for a queue run created after this guard run first enqueued the PR.
The queue's configured merge method applies; no administrator bypass is used.
Rerunning the guard for a PR that is already queued resumes the wait.
With several distinct PR numbers, each guard runs concurrently and enqueues its
PR as soon as it is ready, so ready PRs can share a merge group.

Not ready (keeps waiting): a required check run missing, still queued or in
progress, skipped or neutral; mergeability UNKNOWN. A workflow_dispatch or push
run on the same commit is not evidence: it tests the branch head, not the merge
with the base branch. `gh pr checks` exit 0 is not evidence either. The queue
requires the Ubuntu child of "Rust contracts", and the macOS child too when the
change touches macOS code (scripts/ci_mac_needed.py).

Options:
  --repo      owner/name; default: the repository gh resolves (or GH_REPO)
  --interval  seconds between polls (default 60, minimum 60)
  --timeout   total seconds to wait before giving up (default 7200)

Environment:
  OTTTO_PR_TITLE_DENY_FILE  extended regexes, one per line, that the PR title
                            must not match; default
                            ${XDG_CONFIG_HOME:-~/.config}/ottto/pr-title-deny.ere.
                            No file means no title check.
  OTTTO_PR_BODY_DENY_FILE   the same for each line of the PR description;
                            default
                            ${XDG_CONFIG_HOME:-~/.config}/ottto/pr-body-deny.ere.

Exit codes:
  0  merged
  2  usage error or missing tool
  3  refused: PR is not open, has merge conflicts (CONFLICTING), its title
     or description matches a deny list, or the base branch has no merge queue
  4  a required check finished without success, or PR removed from merge queue
     (after at most two re-enqueues when GitHub never started a queue job)
  5  the PR head changed while waiting; rerun for the new head
  6  timed out waiting for required checks or the merge queue
  7  a gh command failed (view, rules, ready, or enqueue)

Batch mode prefixes each guard's output with its PR number and prints one
summary line per PR. The batch exits 0 if all merged. Otherwise it returns the
highest-priority failure in order 2, 7, 3, 4, 5, 6, then the first unexpected
nonzero status in input order. INT and TERM stop the guards (130 and 143).
USAGE
}

log() {
  printf 'pr-merge-guard: %s\n' "$*" >&2
}

die() {
  local code="$1"
  shift
  log "$*"
  exit "$code"
}

is_uint() {
  case "$1" in
    ''|*[!0-9]*) return 1 ;;
    *) return 0 ;;
  esac
}

stop_batch() {
  local status="$1" pid
  trap '' INT TERM
  # Each worker has its own process group, including its poll and output commands.
  for pid in $(jobs -pr); do
    kill -TERM -- "-$pid" 2>/dev/null || true
  done
  wait
  exit "$status"
}

run_batch() {
  local prs=("$@") pids=() statuses=()
  local pr i status result priority batch_priority=0 batch_status=0

  set -m
  trap 'stop_batch 130' INT
  trap 'stop_batch 143' TERM
  for pr in "${prs[@]}"; do
    (
      set +m
      "$BASH" "${BASH_SOURCE[0]}" --interval "$interval" --timeout "$timeout" "$pr" 2>&1 \
        | awk -v prefix="#$pr: " '{ print prefix $0; fflush() }'
    ) &
    pids+=("$!")
  done

  for i in "${!pids[@]}"; do
    status=0
    wait "${pids[i]}" || status=$?
    statuses[i]="$status"
  done

  for i in "${!prs[@]}"; do
    status="${statuses[i]}"
    case "$status" in
      0) result=merged; priority=0 ;;
      "$EXIT_USAGE") result=usage; priority=7 ;;
      "$EXIT_GH") result=gh-error; priority=6 ;;
      "$EXIT_REFUSED") result=refused; priority=5 ;;
      "$EXIT_RED") result=red; priority=4 ;;
      "$EXIT_HEAD_MOVED") result=head-moved; priority=3 ;;
      "$EXIT_TIMEOUT") result=timeout; priority=2 ;;
      *) result=failed; priority=1 ;;
    esac
    printf '#%s %s exit=%s\n' "${prs[i]}" "$result" "$status"
    if [ "$priority" -gt "$batch_priority" ]; then
      batch_priority="$priority"
      batch_status="$status"
    fi
  done
  exit "$batch_status"
}

prs=()
interval="$DEFAULT_INTERVAL"
timeout="$DEFAULT_TIMEOUT"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --repo)
      [ "$#" -ge 2 ] || die "$EXIT_USAGE" "--repo requires a value"
      export GH_REPO="$2"
      shift 2
      ;;
    --interval)
      [ "$#" -ge 2 ] || die "$EXIT_USAGE" "--interval requires a value"
      interval="$2"
      shift 2
      ;;
    --timeout)
      [ "$#" -ge 2 ] || die "$EXIT_USAGE" "--timeout requires a value"
      timeout="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      usage >&2
      die "$EXIT_USAGE" "unknown option: $1"
      ;;
    *)
      prs+=("$1")
      shift
      ;;
  esac
done

[ -n "${prs[0]:-}" ] || { usage >&2; die "$EXIT_USAGE" "missing PR number"; }
if [ "${#prs[@]}" -eq 1 ]; then
  pr="${prs[0]}"
  is_uint "$pr" || die "$EXIT_USAGE" "PR must be a number: $pr"
  pr=$((10#$pr))
else
  seen=" "
  for i in "${!prs[@]}"; do
    pr="${prs[i]}"
    is_uint "$pr" || die "$EXIT_USAGE" "PR must be a number: $pr"
    # Strip leading zeroes so alternate spellings cannot launch two guards.
    number="${pr#"${pr%%[!0]*}"}"
    number="${number:-0}"
    [ "$number" = "$((10#$number))" ] || die "$EXIT_USAGE" "PR number is out of range: $pr"
    case "$seen" in
      *" $number "*) die "$EXIT_USAGE" "duplicate PR number: $pr" ;;
    esac
    seen="$seen$number "
    prs[i]="$number"
  done
fi
is_uint "$interval" || die "$EXIT_USAGE" "--interval must be whole seconds: $interval"
is_uint "$timeout" || die "$EXIT_USAGE" "--timeout must be whole seconds: $timeout"
[ "$interval" -ge "$MIN_INTERVAL" ] \
  || die "$EXIT_USAGE" "--interval must be at least $MIN_INTERVAL seconds"

if [ "${#prs[@]}" -gt 1 ]; then
  run_batch "${prs[@]}"
fi

for tool in gh jq; do
  command -v "$tool" >/dev/null 2>&1 || die "$EXIT_USAGE" "required command not found: $tool"
done

pr_json=""
read_pr() {
  pr_json="$(gh pr view "$pr" --json "$PR_FIELDS")" \
    || die "$EXIT_GH" "gh pr view $pr failed"
}

pr_field() {
  printf '%s' "$pr_json" | jq -r ".$1 // empty"
}

refuse_unmergeable() {
  local state mergeable
  state="$(pr_field state)"
  mergeable="$(pr_field mergeable)"
  [ "$state" = OPEN ] || die "$EXIT_REFUSED" "PR #$pr is $state, not OPEN"
  if [ "$mergeable" = CONFLICTING ]; then
    die "$EXIT_REFUSED" "PR #$pr has merge conflicts (CONFLICTING); GitHub starts no pull-request run for it. Rebase onto the base branch, regenerate generated files, push, and rerun."
  fi
}

# refuse_denied_field <json field> <name in messages> <deny file>
# The title is the squash subject and the description stays public: refuse text
# that matches the local deny list. Messages name no pattern, so the list itself
# is never printed. A list that cannot be read or evaluated refuses rather than
# letting the text through.
refuse_denied_field() {
  local field="$1" name="$2" file="$3" patterns pattern text line status=0
  [ -s "$file" ] || return 0
  # Blank and comment lines are dropped: an empty pattern would match any text.
  patterns="$(grep -Ev '^[[:space:]]*(#|$)' "$file")" || status=$?
  [ "$status" -le 1 ] \
    || die "$EXIT_REFUSED" "the $name deny list ($file) could not be read; fix it and rerun"
  # Descriptions edited in the browser have CRLF line ends.
  text="$(pr_field "$field" | tr -d '\r')"
  while IFS= read -r pattern; do
    [ -n "$pattern" ] || continue
    status=0
    line="$(grep -En -m1 -e "$pattern" <<<"$text" 2>/dev/null)" || status=$?
    case "$status" in
      0) die "$EXIT_REFUSED" "PR #$pr $name matches the $name deny list ($file) in line ${line%%:*}; edit the $name and rerun" ;;
      1) ;;
      *) die "$EXIT_REFUSED" "the $name deny list ($file) could not be evaluated; fix it and rerun" ;;
    esac
  done <<<"$patterns"
}

refuse_denied_text() {
  refuse_denied_field title title "$TITLE_DENY_FILE"
  refuse_denied_field body description "$BODY_DENY_FILE"
}

# Prints "<verdict>|<detail>" for the required checks on $1, judging for each
# name the newest check run that belongs to a pull_request workflow run for
# this PR and base in that check's workflow. <verdict> is success (all passed), red (at least one
# finished without success; <detail> names them) or wait (<detail> lists the
# others as missing, pending or notready:<skipped|neutral|cancelled run>).
# A push or marking the PR ready can start two runs of a workflow, and GitHub
# cancels one. Its checks can get higher ids than those of the run that goes on, so a
# cancelled run is left out once a newer run of its workflow exists. Without a
# newer one, a check that passed in a cancelled run is not ready. Check runs are read
# page by page (a busy commit can have more than 100); a listing that still does
# not hold every run of the commit is "wait", never a verdict.
# Returns non-zero on API errors. GitHub leaves pull_requests empty on runs for
# fork PRs, so for a cross-repository PR a run with no PR links counts when its
# head repository and branch match the PR's.
checks_status() {
  local sha="$1" checks runs pr_view
  checks="$(gh api "repos/{owner}/{repo}/commits/$sha/check-runs?filter=all&per_page=100" \
    --paginate --jq '{total_count, check_runs}')" || return 1
  checks="$(printf '%s\n' "$checks" | jq -s '{
    total_count: (map(.total_count // 0) | max // 0),
    check_runs: (map(.check_runs // []) | add // [] | unique_by(.id))}')" || return 1
  runs="$(gh api "repos/{owner}/{repo}/actions/runs?head_sha=$sha&event=pull_request&per_page=100")" \
    || return 1
  # Without the description, which can be too long for a command argument.
  pr_view="$(printf '%s' "$pr_json" | jq -c 'del(.body)')" || return 1
  jq -nr \
    --argjson required "$REQUIRED_CHECKS" \
    --arg sha "$sha" \
    --argjson pr "$pr" \
    --argjson pr_view "$pr_view" \
    --argjson checks "$checks" \
    --argjson runs "$runs" '
      $pr_view.baseRefName as $base
      | "\($pr_view.headRepositoryOwner.login)/\($pr_view.headRepository.name)" as $head_repo
      | [ $runs.workflow_runs[]?
        | select(.event == "pull_request" and .head_sha == $sha)
        | select(.path as $path | any($required[]; . == $path))
        | select(
            any(.pull_requests[]?; .number == $pr and .base.ref == $base)
            or ($pr_view.isCrossRepository == true
                and ((.pull_requests // []) | length) == 0
                and .head_branch == $pr_view.headRefName
                and .head_repository.full_name == $head_repo))
        | {id: .check_suite_id, path, run: .id, cancelled: (.conclusion == "cancelled")} ] as $all
      | [ $all[] | . as $one
          | select((.cancelled and any($all[]; .path == $one.path and .run > $one.run)) | not) ] as $suites
      | [ $checks.check_runs[]?
          | select(.head_sha == $sha)
          | .check_suite.id as $id
          | . + ([ $suites[] | select(.id == $id) | {path, cancelled} ] | first // {})
          | select(.path != null) ] as $pr_checks
      | [ $required | to_entries[] | .key as $name | .value as $path
          | ([ $pr_checks[] | select(.name == $name and .path == $path) ] | sort_by(.id) | last)
          | { name: $name,
              state: (if . == null then "missing"
                elif .status != "completed" then "pending"
                elif .cancelled and any(.conclusion; . == "success" or . == "skipped" or . == "neutral")
                  then "notready:cancelled run"
                elif .conclusion == "success" then "success"
                elif $name == "Rust contracts" and .conclusion == "skipped"
                  then "success"
                elif .conclusion == "skipped" or .conclusion == "neutral"
                  then "notready:\(.conclusion)"
                else "red:\(.conclusion)"
                end) } ] as $states
      | [ $states[] | select(.state | startswith("red:")) ] as $red
      | if ($checks.total_count // 0) > ($checks.check_runs // [] | length) then
          "wait|commit has \($checks.total_count) check runs, listing returned \($checks.check_runs | length); not judged"
        elif ($red | length) > 0 then
          "red|" + ([ $red[] | "\"\(.name)\" concluded \(.state | ltrimstr("red:"))" ]
                    | join(", "))
        elif all($states[]; .state == "success") then "success|"
        else
          "wait|" + ([ $states[] | select(.state != "success")
                       | "\"\(.name)\" \(.state)" ] | join(", "))
        end'
}

# Best-effort diagnostics: queue heads differ from the PR head, so identify the
# latest Public CI queue run by GitHub's queue branch prefix, not the PR SHA.
# Id of the newest merge_group run of ci.yml for this PR, or 0.
newest_queue_run_id() {
  local runs
  runs="$(gh api "repos/{owner}/{repo}/actions/runs?event=merge_group&per_page=100")" || { echo 0; return; }
  printf '%s' "$runs" | jq -r --arg prefix "gh-readonly-queue/$base/pr-$pr-" --arg workflow "$CI_WORKFLOW" '
    [.workflow_runs[]?
     | select(.event == "merge_group" and .path == $workflow)
     | select((.head_branch // "") | startswith($prefix)) | .id]
    | max // 0' 2>/dev/null || echo 0
}

queue_run_id=""
report_queue_failure() {
  local runs detail
  queue_run_id=""
  if runs="$(gh api "repos/{owner}/{repo}/actions/runs?event=merge_group&per_page=100")"; then
    detail="$(printf '%s' "$runs" | jq -r \
      --arg prefix "gh-readonly-queue/$base/pr-$pr-" --arg workflow "$CI_WORKFLOW" '
        [.workflow_runs[]?
         | select(.event == "merge_group" and .path == $workflow)
         | select((.head_branch // "") | startswith($prefix))]
        | sort_by(.id) | last
        | select(. != null)
        # A failed required job ejects the PR while the run is still going
        # (the macOS job runs on), so an unfinished run is reported too.
        | select(.conclusion != "success"
                 and .conclusion != "skipped" and .conclusion != "neutral")
        | "merge_group run \(.id): \(.conclusion // .status) \(.html_url) (head \(.head_sha))"')" || detail=""
    if [ -n "$detail" ]; then
      log "$detail"
      queue_run_id="$(printf '%s' "$detail" | sed -n 's/^merge_group run \([0-9]*\):.*/\1/p')"
    fi
  else
    log "could not read merge_group runs for queue failure diagnostics"
  fi
}

# gh pr merge enqueues through enablePullRequestAutoMerge, which depends on the
# repository allowing auto-merge; the direct mutation does not.
enqueue() {
  local pr_id
  pr_id="$(pr_field id)"
  [ -n "$pr_id" ] || return 1
  # GraphQL variables must reach GitHub literally.
  # shellcheck disable=SC2016
  gh api graphql -f pr_id="$pr_id" -f head="$head_sha" \
    -f query='mutation($pr_id: ID!, $head: GitObjectID!) { enqueuePullRequest(input: {pullRequestId: $pr_id, expectedHeadOid: $head}) { mergeQueueEntry { state position } } }' \
    >/dev/null
}

# The budget is spent by sleeping or by wall-clock time, whichever runs out
# first: slow API calls and gh retries count too.
elapsed() {
  local wall=$((SECONDS - started_at))
  if [ "$wall" -gt "$waited" ]; then echo "$wall"; else echo "$waited"; fi
}

out_of_time() {
  [ "$(elapsed)" -ge "$timeout" ]
}

queue_query() {
  # GraphQL variables must reach GitHub literally.
  # shellcheck disable=SC2016
  gh api graphql -F owner='{owner}' -F name='{repo}' -F number="$pr" \
    -f query='query($owner: String!, $name: String!, $number: Int!) {
      repository(owner: $owner, name: $name) {
        pullRequest(number: $number) {
          state headRefOid mergeCommit { oid } mergeQueueEntry { state position }
          autoMergeRequest { enabledAt }
        }
      }
    }'
}

# Returns 0 when queue run $1 has finished, every one of its jobs is listed,
# and every root failure is an annotated runner acquisition miss.
# The Rust aggregate can run and fail specifically because a required child
# missed acquisition. Its own coverage, setup or other failure still blocks.
# 2 while the run or a job is unfinished; 1 otherwise, including any read error.
not_acquired_only() {
  local run jobs bad id
  run="$(gh api "repos/{owner}/{repo}/actions/runs/$1")" || return 1
  printf '%s' "$run" | jq -e '.status == "completed"' >/dev/null || return 2
  jobs="$(gh api "repos/{owner}/{repo}/actions/runs/$1/jobs?per_page=100")" || return 1
  printf '%s' "$jobs" | jq -e '(.jobs | type) == "array" and .total_count == (.jobs | length)' >/dev/null \
    || return 1
  if printf '%s' "$jobs" | jq -e 'any(.jobs[]; .status != "completed")' >/dev/null; then
    return 2
  fi
  bad="$(printf '%s' "$jobs" | jq -r '
    def bad: .conclusion != "success" and .conclusion != "skipped" and .conclusion != "neutral";
    def unstarted: all(.steps[]?; .conclusion == null);
    def child_gate_failed:
      .name == "Rust contracts" and .conclusion == "failure"
      and ([.steps[]? | select(.conclusion != "success" and .conclusion != "skipped") |
             [.name, .conclusion]] == [["Require Rust children", "failure"]]);
    def children:
      [.[] | select(.name == "Rust contracts (macOS)" or .name == "Rust contracts (Ubuntu)")];
    .jobs as $all
    | ($all | children) as $children
    | if ($children | length) > 0 and (
           ([$children[].name] | sort) != ["Rust contracts (Ubuntu)", "Rust contracts (macOS)"]
           or ([$all[] | select(.name == "Rust contracts")] | length) != 1
         ) then "no"
      # The macOS child is skipped for a change with no macOS code.
      elif any($children[]; .conclusion == "neutral"
               or (.conclusion == "skipped" and .name != "Rust contracts (macOS)")) then "no"
      else
        [$all[] | select(bad)] as $bad
        | if any($children[]; bad and unstarted) then
            [$bad[] | select(child_gate_failed | not)]
          else $bad
          end
        | if length == 0 or any(.[]; unstarted | not) then "no" else .[].id end
      end')" || return 1
  [ -n "$bad" ] && [ "$bad" != no ] || return 1
  for id in $bad; do
    gh api "repos/{owner}/{repo}/check-runs/$id/annotations" \
      | jq -e --arg text "$NOT_ACQUIRED" 'any(.[]?; (.message // "") | contains($text))' >/dev/null \
      || return 1
  done
}

# True when the PR's current head is queued or already merged. Any read error
# or head mismatch is false, so the caller reports the enqueue failure.
already_queued() {
  local response
  response="$(queue_query)" || return 1
  printf '%s' "$response" | jq -e --arg sha "$head_sha" '
    select((.errors // [] | length) == 0)
    | .data.repository.pullRequest
    | select(.headRefOid == $sha)
    | select(.state == "MERGED" or .mergeQueueEntry != null)' >/dev/null
}

# A single small GraphQL read per queue poll supplies membership, PR state,
# head-movement protection, and the resulting merge SHA. API errors are retried
# within the original invocation's timeout, never treated as queue removal.
wait_for_queue() {
  local response queued_pr state current_sha entry seen_queue=false absent=0
  local requeues=0 unfinished=0 verdict
  while :; do
    if response="$(queue_query)" && queued_pr="$(printf '%s' "$response" | jq -ce '
        select((.errors // [] | length) == 0)
        | .data.repository.pullRequest
        | select(.state != null and .headRefOid != null)')"; then
      current_sha="$(printf '%s' "$queued_pr" | jq -r '.headRefOid')"
      if [ "$current_sha" != "$head_sha" ]; then
        die "$EXIT_HEAD_MOVED" "PR #$pr head moved from $head_sha to $current_sha; rerun to wait for the new head"
      fi
      state="$(printf '%s' "$queued_pr" | jq -r '.state')"
      if [ "$state" = MERGED ]; then
        log "merged PR #$pr at merge SHA $(printf '%s' "$queued_pr" | jq -r '.mergeCommit.oid // "unknown"')"
        exit 0
      fi
      entry="$(printf '%s' "$queued_pr" | jq -r '.mergeQueueEntry // empty | "\(.state) (position \(.position))"')"
      if [ -n "$entry" ]; then
        seen_queue=true
        absent=0
        log "PR #$pr in merge queue: $entry"
      elif [ "$seen_queue" = false ] && [ "$state" = OPEN ] \
        && [ "$(printf '%s' "$queued_pr" | jq -r '.autoMergeRequest != null')" = true ]; then
        # gh may enable auto-merge instead of enqueueing when another branch
        # requirement is pending. Do not report removal before admission.
        log "PR #$pr awaiting merge queue admission (auto-merge pending)"
      else
        # GitHub can drop the queue entry a moment before the PR reads as
        # MERGED; only a second consecutive open-and-unqueued read is removal.
        absent=$((absent + 1))
        if [ "$absent" -lt 2 ]; then
          log "PR #$pr not visible in the merge queue; rechecking before reporting removal"
        else
          report_queue_failure
          verdict=1
          # Only a run newer than the one behind the last re-enqueue counts:
          # the old run says nothing about why the new entry left the queue.
          if [ -n "$queue_run_id" ] && [ "$queue_run_id" -gt "$used_run" ] \
            && [ "$requeues" -lt "$MAX_NOT_ACQUIRED_REQUEUES" ]; then
            verdict=0
            not_acquired_only "$queue_run_id" || verdict=$?
          fi
          if [ "$verdict" = 2 ] && [ "$unfinished" -lt 10 ]; then
            unfinished=$((unfinished + 1))
            absent=1
            log "merge_group run $queue_run_id still has unfinished jobs; waiting before judging the removal"
          elif [ "$verdict" = 0 ]; then
            requeues=$((requeues + 1))
            used_run="$queue_run_id"
            unfinished=0
            log "merge_group run $queue_run_id never got a runner (GitHub capacity); enqueuing PR #$pr again ($requeues of $MAX_NOT_ACQUIRED_REQUEUES)"
            enqueue || already_queued \
              || die "$EXIT_GH" "re-enqueueing PR #$pr at $head_sha failed"
            seen_queue=false
            absent=0
          else
            die "$EXIT_RED" "PR #$pr removed from merge queue; not merged"
          fi
        fi
      fi
    else
      log "GitHub queue API read failed; continuing to wait"
    fi
    if out_of_time; then
      die "$EXIT_TIMEOUT" "timed out after $(elapsed)s waiting for PR #$pr in the merge queue"
    fi
    sleep "$interval"
    waited=$((waited + interval))
  done
}

read_pr
refuse_unmergeable
refuse_denied_text
base="$(pr_field baseRefName)"
base_path="$(printf '%s' "$base" | jq -sRr @uri)"
rules="$(gh api "repos/{owner}/{repo}/rules/branches/$base_path")" \
  || die "$EXIT_GH" "could not read rules for base branch $base"
has_queue="$(printf '%s' "$rules" | jq -r 'if type == "array" then any(.[]; .type == "merge_queue") else error("expected rules array") end')" \
  || die "$EXIT_GH" "invalid rules response for base branch $base"
[ "$has_queue" = true ] \
  || die "$EXIT_REFUSED" "no merge queue on $base: \"Rust contracts\" runs only in the merge queue, so this guard cannot merge"
head_sha="$(pr_field headRefOid)"
[ -n "$head_sha" ] || die "$EXIT_GH" "gh pr view $pr returned no headRefOid"

if [ "$(pr_field isDraft)" = true ]; then
  log "PR #$pr is a draft; marking it ready for review"
  gh pr ready "$pr" >/dev/null || die "$EXIT_GH" "gh pr ready $pr failed"
fi

log "PR #$pr head $head_sha: waiting for the required checks $REQUIRED_CHECKS (interval ${interval}s, timeout ${timeout}s)"
waited=0
started_at=$SECONDS
# Queue runs at or below this id predate this guard run's enqueue.
used_run=0
while :; do
  read_pr
  refuse_unmergeable
  refuse_denied_text
  current_sha="$(pr_field headRefOid)"
  if [ "$current_sha" != "$head_sha" ]; then
    die "$EXIT_HEAD_MOVED" "PR #$pr head moved from $head_sha to $current_sha; rerun to wait for the new head"
  fi

  if status="$(checks_status "$head_sha")"; then
    detail="${status#*|}"
    case "$status" in
      success\|*)
        mergeable="$(pr_field mergeable)"
        if [ "$mergeable" = MERGEABLE ]; then
          log "all required PR checks passed on $head_sha; enqueuing PR #$pr"
          used_run="$(newest_queue_run_id)"
          if ! enqueue; then
            # A rerun after a timeout finds the PR already queued (or just
            # merged); resume waiting instead of reporting a gh failure.
            if already_queued; then
              log "PR #$pr is already in the merge queue or merged; resuming the wait"
            else
              die "$EXIT_GH" "enqueueing PR #$pr at $head_sha failed"
            fi
          fi
          wait_for_queue # exits
        fi
        log "all required checks passed; mergeability is ${mergeable:-unknown}, waiting"
        ;;
      red\|*)
        die "$EXIT_RED" "$detail on $head_sha; not merging"
        ;;
      *)
        log "required checks on $head_sha not ready: $detail"
        ;;
    esac
  else
    log "GitHub API read failed; treating as not ready"
  fi

  if out_of_time; then
    die "$EXIT_TIMEOUT" "timed out after $(elapsed)s waiting for the required checks on $head_sha; not merging"
  fi
  sleep "$interval"
  waited=$((waited + interval))
done

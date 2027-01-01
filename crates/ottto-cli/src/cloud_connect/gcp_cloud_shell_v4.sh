#!/usr/bin/env bash
# Ottto: read-only access to Vertex AI billing and optional usage. Script v4.
# Run with the pin-only setup code from the Ottto CLI.
set +ax
set -euf -o pipefail
export LC_ALL=C
umask 077

PROJECT_RE='^[a-z][a-z0-9-]{4,28}[a-z0-9]$'
DATASET_RE='^[A-Za-z0-9_]+$'
TABLE_RE='^[a-z][a-z0-9-]{4,28}[a-z0-9][.]([A-Za-z0-9_]+)[.]gcp_billing_export_([A-Za-z0-9_]+)$'
LOCATION_RE='^[A-Za-z][A-Za-z0-9-]{1,39}$'
BQ=https://bigquery.googleapis.com/bigquery/v2/projects
METRICS_ROLE=otttoMetricsTsReader
METRICS_PERMISSION=monitoring.timeSeries.list
AWS_ACCOUNT=800557028100

say() { printf '%s\n' "$*" >&2; }
die() { local code=$1; shift; say "Stopped: $*"; exit "$code"; }
valid_table() {
  # macOS's regex library caps interval notation at 255.
  [[ "$1" =~ $TABLE_RE ]] && [ "${#BASH_REMATCH[1]}" -le 1024 ] && [ "${#BASH_REMATCH[2]}" -le 1000 ]
}

SETUP_RE='^OTTTO-SETUP-([a-z2-7]{26})$'
[[ "${1:-}" =~ $SETUP_RE ]] || die 2 "Run with the setup code from the Ottto page."
PIN26=${BASH_REMATCH[1]}
shift
P8=${PIN26:0:8}
POOL=ottto-$P8
PROVIDER=ottto-aws-$P8
VIEW_ID=vertex_rows_$P8
ARN="arn:aws:sts::$AWS_ACCOUNT:assumed-role/ottto-gcp-connector/ottto-$PIN26"
CONDITION="assertion.arn == '$ARN'"
POOL_DESCRIPTION="Ottto read-only access for $PIN26"

PLAN=0 JSON=0 YES=0 UNDO=0
TABLE='' LOC='' VIEW_ARG='' DEST='' METRICS='' EXPECT_ACCOUNT='' EXPECT_LOCATION=''
while [ "$#" -gt 0 ]; do
  case "$1" in
    --plan-only) PLAN=1 ;;
    --json) JSON=1 ;;
    --yes) YES=1 ;;
    --undo) UNDO=1 ;;
    --table|--location|--view|--metrics-project|--result-file|--expect-account|--expect-location)
      [ "$#" -ge 2 ] && [[ -n "$2" && "$2" != --* ]] || die 2 "Give $1 a value."
      case "$1" in
        --table)
          if [ -n "$TABLE" ] || ! valid_table "$2"; then
            die 2 "Give --table one billing export in P.D.T form."
          fi
          TABLE=$2 ;;
        --location)
          [ -z "$LOC" ] && [[ "$2" =~ $LOCATION_RE ]] || die 2 "Give --location one Google Cloud location."
          LOC=$2 ;;
        --view)
          [ -z "$VIEW_ARG" ] || die 2 "Give --view one saved view id."
          VIEW_ARG=$2 ;;
        --metrics-project)
          [[ "$2" =~ $PROJECT_RE ]] || die 2 "Give --metrics-project a Google Cloud project id."
          METRICS+="$2"$'\n' ;;
        --result-file)
          [ -z "$DEST" ] || die 2 "Give --result-file one path."
          DEST=$2 ;;
        --expect-account)
          [ -z "$EXPECT_ACCOUNT" ] && [[ "$2" == ?*@?* && "$2" != *[[:space:]]* ]] \
            || die 2 "Give --expect-account one Google account email."
          EXPECT_ACCOUNT=$2 ;;
        --expect-location)
          [ -z "$EXPECT_LOCATION" ] && [[ "$2" =~ $LOCATION_RE ]] \
            || die 2 "Give --expect-location one Google Cloud location."
          EXPECT_LOCATION=$2 ;;
      esac
      shift ;;
    *) die 2 "Unknown option. Use --table, --metrics-project, --plan-only, --json, --yes, --result-file, --expect-account, --expect-location or --undo." ;;
  esac
  shift
done
MAX_METRICS=20
if [ "$(printf '%s' "$METRICS" | sort -u | awk 'NF { n++ } END { print n + 0 }')" -gt "$MAX_METRICS" ]; then
  die 2 "Give at most $MAX_METRICS --metrics-project values."
fi
if [ "$UNDO" = 1 ]; then
  [ -z "$EXPECT_LOCATION" ] || die 2 "Use --location with --undo instead of --expect-location."
  [ "$PLAN" = 0 ] && [ -n "$TABLE" ] && [ -n "$LOC" ] && [ -n "$VIEW_ARG" ] && [ -z "$DEST" ] \
    || die 2 "Use --undo with --table, --location and --view."
elif [ -n "$LOC$VIEW_ARG" ]; then
  die 2 "Use --location and --view with --undo."
fi

split_table() {
  PROJECT=${TABLE%%.*}
  local rest=${TABLE#*.}
  EXPORT_DS=${rest%%.*}
  EXPORT_ID=${rest#*.}
  BQ_PROJECT=$BQ/$PROJECT
  EXPORT_URL=$BQ_PROJECT/datasets/$EXPORT_DS
  TABLE_URL=$EXPORT_URL/tables/$EXPORT_ID
}
set_view_names() {
  local loc_slug
  loc_slug=$(printf '%s' "$LOC" | tr '[:upper:]-' '[:lower:]_')
  VIEW_DS=ottto_ai_billing_$loc_slug
  VIEW=$PROJECT.$VIEW_DS.$VIEW_ID
  VIEW_DS_URL=$BQ_PROJECT/datasets/$VIEW_DS
  VIEW_URL=$VIEW_DS_URL/tables/$VIEW_ID
}
if [ "$UNDO" = 1 ]; then
  split_table
  set_view_names
  [ "$VIEW_ARG" = "$VIEW" ] && [ "$VIEW_DS" != "$EXPORT_DS" ] \
    || die 2 "The saved view does not match this setup code, export project and location."
fi

for tool in gcloud jq curl base64; do
  command -v "$tool" >/dev/null || die 3 "$tool is missing. Run this in Google Cloud Shell."
done
for name in $(compgen -e); do
  case "$name" in
    CLOUDSDK_API_ENDPOINT_OVERRIDES_*|CLOUDSDK_AUTH_*)
      die 3 "Unset $name and run again." ;;
  esac
done
ACCT=$(gcloud config get-value account 2>/dev/null) || die 3 "Could not read your Google Cloud account."
[[ -n "$ACCT" && "$ACCT" != '(unset)' && "$ACCT" != *[[:space:]]* ]] \
  || die 3 "Sign in to Google Cloud and run again."
if [ "$PLAN" = 0 ] && [ -n "$EXPECT_ACCOUNT" ] && [ "$ACCT" != "$EXPECT_ACCOUNT" ]; then
  die 6 "The active Google account changed. Select $EXPECT_ACCOUNT and run again."
fi
export CLOUDSDK_CORE_ACCOUNT=$ACCT CLOUDSDK_CORE_DISABLE_PROMPTS=1
gc() { gcloud "$@" --account="$ACCT" </dev/null; }
CONFIG=$(gc config list --all --format=json 2>/dev/null) || die 3 "Could not read your Google Cloud settings."
jq -e '
  def set_value: . != null and . != "" and . != "(unset)";
  (. | type == "object") and
  (.auth.impersonate_service_account | set_value | not) and
  (.auth.credential_file_override | set_value | not) and
  (.auth.access_token_file | set_value | not) and
  (.auth.disable_credentials | set_value | not) and
  ([.api_endpoint_overrides // {} | .[] | select(set_value)] | length == 0)
' >/dev/null 2>&1 <<< "$CONFIG" || die 3 "Clear Google Cloud account impersonation, credential and endpoint overrides, then run again."

print_undo() {
  local p
  say "Stopped part way. To undo what was created, run:"
  {
    printf '  bash %q OTTTO-SETUP-%s --undo --table %s --location %s --view %s' "$0" "$PIN26" "$TABLE" "$LOC" "$VIEW"
    for p in $METRICS; do printf ' --metrics-project %s' "$p"; done
    printf ' --expect-account %q --yes\n' "$ACCT"
  } >&2
}
APPLYING=0 VIEW_AUTHORIZED=0 EXIT_STAGE=3 RESULT_TMP='' WORK=''
on_exit() {
  local rc=$?
  [ -z "$RESULT_TMP" ] || rm -f -- "$RESULT_TMP"
  case "$rc" in
    0|2|3|4|5|6) ;;
    *) rc=$EXIT_STAGE; say "Stopped: Setup could not finish." ;;
  esac
  # A conflicting identity can appear after preflight. Never suggest deleting
  # it automatically, but account for the authorization already written.
  if [ "$rc" = 5 ] && [ "$APPLYING" = 1 ]; then
    if undo_state; then print_undo; else print_manual_undo; fi
  elif [ "$rc" = 6 ] && [ "$VIEW_AUTHORIZED" = 1 ]; then
    print_manual_undo
  fi
  [ -z "$WORK" ] || rm -rf -- "$WORK"
  exit "$rc"
}
trap on_exit EXIT
WORK=$(mktemp -d "${TMPDIR:-/tmp}/ottto-gcp.XXXXXXXX") || die 3 "Could not make a private temporary directory."
# Drop any inherited export attribute before storing the token.
unset TOKEN
TOKEN=$(gc auth print-access-token 2>/dev/null) || die 3 "Could not sign in to Google Cloud."
[[ -n "$TOKEN" && "$TOKEN" != *[$'\r\n']* ]] || die 3 "Could not sign in to Google Cloud."

# Keep Google response bodies private, even when a request fails.
request() {
  local method=$1 url=$2 body=${3:-} etag=${4:-}
  set -- -q -s --max-time 30 -X "$method" -o "$WORK/reply" -w '%{http_code}'
  if [ -n "$body" ]; then
    printf '%s' "$body" > "$WORK/request" || die "$EXIT_STAGE" "Could not prepare a Google Cloud request."
    set -- "$@" -H 'Content-Type: application/json' --data-binary "@$WORK/request"
  fi
  if [ -n "$etag" ]; then set -- "$@" -H "If-Match: $etag"; fi
  : > "$WORK/reply"
  HTTP_STATUS=$(curl "$@" -H @<(printf 'Authorization: Bearer %s\n' "$TOKEN") "$url" </dev/null 2>/dev/null) || HTTP_STATUS=000
  HTTP_REASON=''
  [[ "$HTTP_STATUS" == 2[0-9][0-9] ]] && return 0
  HTTP_REASON=$(jq -r '.error.errors[0].reason // .error.status // empty' "$WORK/reply" 2>/dev/null) || HTTP_REASON=''
  return 1
}
http_error() {
  local reason_re='^[A-Za-z][A-Za-z0-9_]{0,79}$'
  if [[ "$HTTP_REASON" =~ $reason_re ]]; then
    say "HTTP $HTTP_STATUS ($HTTP_REASON)."
  else
    say "HTTP $HTTP_STATUS."
  fi
}
http_retryable() {
  case "$HTTP_STATUS" in 000|408|429|5[0-9][0-9]) return 0 ;; esac
  case "$HTTP_REASON" in
    rateLimitExceeded|jobBackendError|jobInternalError|jobRateLimitExceeded|backendError|internalError|timeout)
      return 0 ;;
  esac
  return 1
}
retry_request() {
  local delay
  for delay in 1 2 4 0; do
    if request "$@"; then return 0; fi
    if [ "$delay" = 0 ] || ! http_retryable; then return 1; fi
    sleep "$delay"
  done
}

HAS_TTY=0
if ( : </dev/tty ) 2>/dev/null; then HAS_TTY=1; fi
confirm() {
  local ok=''
  [ "$YES" = 0 ] || return 0
  [ "$HAS_TTY" = 1 ] || die 4 "Run again with --yes to proceed."
  printf 'Proceed? [y/N] ' >&2
  IFS= read -r ok </dev/tty || true
  case "$ok" in y|Y) ;; *) die 4 "You answered no. Nothing changed." ;; esac
}
list_ids() {
  # Called in a subshell. Follow page tokens without putting unchecked text in a URL.
  local url=$1 kind=$2 token='' page=''
  while :; do
    if ! request GET "$url?maxResults=500$page"; then
      # Projects without BigQuery access can reject the first dataset request.
      # A later page or a table list belongs to a scan already in progress.
      if [ "$kind" = datasets ] && [ -z "$page" ] && [ "$HTTP_STATUS" = 403 ] \
        && [ "$HTTP_REASON" != quotaExceeded ] && ! http_retryable; then
        return 0
      fi
      : > "$WORK/list-failed"
      return 0
    fi
    jq -r --arg kind "$kind" '
      if $kind == "datasets" then .datasets[]?.datasetReference.datasetId
      else .tables[]? | select(.type == "TABLE") | .tableReference.tableId end
    ' "$WORK/reply"
    token=$(jq -r '.nextPageToken // empty' "$WORK/reply")
    [ -n "$token" ] || return 0
    page="&pageToken=$(jq -nr --arg token "$token" '$token | @uri')"
  done
}
list_tables() {
  local p=$1 ds t full
  for ds in $(list_ids "$BQ/$p/datasets" datasets); do
    [[ "$ds" =~ $DATASET_RE && ${#ds} -le 1024 ]] || continue
    for t in $(list_ids "$BQ/$p/datasets/$ds/tables" tables); do
      full=$p.$ds.$t
      if valid_table "$full"; then printf '%s\n' "$full"; fi
    done
  done
}
discover() {
  local current projects p found='' choices t n=0 answer checked=0 others=0 capped=0
  current=$(gc config get-value project 2>/dev/null) || current=''
  if [[ "$current" =~ $PROJECT_RE ]]; then
    found=$(list_tables "$current")
    checked=1
  fi
  if [ -z "$found" ]; then say "Looking in your other projects (up to 50)..."; fi
  projects=$(gc projects list --format='value(projectId)' --limit=51 2>/dev/null) \
    || die 3 "Could not list your projects. Give the export with --table."
  # Count the current project once, whether or not the list includes it.
  for p in $projects; do
    if [[ "$p" =~ $PROJECT_RE && "$p" != "$current" ]]; then others=$((others + 1)); fi
  done
  if [ $((checked + others)) -gt 50 ]; then capped=1; fi
  if [ -z "$found" ] || [ "$capped" = 1 ]; then
    for p in $projects; do
      if [[ "$p" =~ $PROJECT_RE && "$p" != "$current" ]]; then
        if [ "$checked" = 50 ]; then break; fi
        found+=$'\n'"$(list_tables "$p")"
        checked=$((checked + 1))
      fi
    done
  fi
  # Prefer the detailed export to the standard export of the same account.
  choices=$(printf '%s\n' "$found" | sort -u | awk 'NF {
    split($0, part, "."); account = part[3]
    if (account ~ /^gcp_billing_export_(resource_)?v1_[0-9A-F_]+$/) {
      detailed = (account ~ /^gcp_billing_export_resource_/)
      sub(/^gcp_billing_export_(resource_)?v1_/, "", account)
      if (!(account in best) || (detailed && !is_detailed[account])) {
        best[account] = $0; is_detailed[account] = detailed
      }
    } else {
      best[$0] = $0
    }
  } END { for (a in best) print best[a] }' | sort)
  local prompt=''
  if [ "$capped" = 1 ]; then
    [ -n "$choices" ] || die 4 "Only 50 projects were checked. Give the export with --table."
    prompt="Only 50 projects were checked. Run again with --table P.D.T to choose a table."
  elif [ -f "$WORK/list-failed" ]; then
    prompt="Could not list all BigQuery datasets or tables. Run again with --table P.D.T."
  elif [ -z "$choices" ]; then
    die 3 "No billing export table found. Turn on the export at https://console.cloud.google.com/billing/export."
  elif [[ "$choices" != *$'\n'* ]]; then
    TABLE=$choices
    return
  fi
  if [[ "$choices" == *$'\n'* ]]; then say "Found several billing tables:"; fi
  for t in $choices; do n=$((n + 1)); say "  $n) $t"; done
  if [ -n "$prompt" ]; then die 4 "$prompt"; fi
  if [ "$HAS_TTY" = 0 ] && [ "$PLAN" = 0 ] && [ "$YES" = 0 ]; then
    die 4 "Run again with --table P.D.T and --yes to proceed."
  fi
  [ "$HAS_TTY" = 1 ] && [ "$YES" = 0 ] || die 4 "Run again with --table P.D.T to choose a table."
  while :; do
    say "Type the number of the table to use and press Enter."
    IFS= read -r answer </dev/tty || die 4 "No table picked. Nothing changed."
    if [[ "$answer" =~ ^[1-9][0-9]*$ && ${#answer} -le ${#n} ]] && [ "$answer" -le "$n" ]; then
      TABLE=$(printf '%s\n' "$choices" | sed -n "${answer}p")
      return
    fi
  done
}

check_permissions() {
  local url=$1 permissions=$2 what=$3
  # A read: Google can answer 429 for a minute after many checks in one project.
  if ! retry_request POST "$url" "$(jq -cn --argjson permissions "$permissions" '{permissions:$permissions}')"; then
    http_error
    if [ "$HTTP_STATUS" = 429 ]; then
      die 3 "Google is limiting requests on $what. Wait a minute, then run again."
    fi
    die 3 "Could not check your access on $what."
  fi
  jq -e --argjson want "$permissions" '($want - (.permissions // [])) == []' "$WORK/reply" >/dev/null 2>&1 \
    || die 3 "You need more permissions on $what. Use Send to your admin on the Ottto page."
}
if [ "$UNDO" = 0 ]; then
  say "Looking around. This changes nothing."
  if [ -z "$TABLE" ]; then discover; fi
  split_table
  say "Using $TABLE."
fi
ACCOUNT_RE='^gcp_billing_export_(resource_)?v1_([0-9A-F]{6})_([0-9A-F]{6})_([0-9A-F]{6})$'
[[ "$EXPORT_ID" =~ $ACCOUNT_RE ]] || die 6 "Use a standard Google Cloud billing export table."
BILLING_ACCOUNT="${BASH_REMATCH[2]}-${BASH_REMATCH[3]}-${BASH_REMATCH[4]}"

print_manual_undo() {
  local p
  say "Remove by hand after verifying the resources belong to this setup."
  say "  In BigQuery, remove the authorized view $VIEW from the access list of $PROJECT.$EXPORT_DS."
  say "  Remove roles/bigquery.dataViewer on $VIEW and roles/bigquery.jobUser in $PROJECT from this principal:"
  say "  ${MEMBER:-the subject $ARN in pool $POOL}"
  for p in $METRICS; do
    say "  In $p, remove projects/$p/roles/$METRICS_ROLE from that same principal."
  done
  say "  In $PROJECT, delete provider $PROVIDER from pool $POOL, then delete $POOL if it has no other providers."
  say "  In BigQuery, delete view $VIEW, then delete dataset $PROJECT.$VIEW_DS only if this setup created it and it is empty."
}
refuse_undo() {
  print_manual_undo
  die 6 "Could not verify this setup owns the remaining resources."
}
NUM=$(gc projects describe "$PROJECT" --format='value(projectNumber)' 2>/dev/null) \
  || NUM=''
if [[ ! "$NUM" =~ ^[0-9]+$ ]]; then
  if [ "$UNDO" = 1 ]; then refuse_undo; fi
  die 3 "Could not read the number for $PROJECT."
fi
MEMBER="principal://iam.googleapis.com/projects/$NUM/locations/global/workloadIdentityPools/$POOL/subject/$ARN"
METRICS=$(printf '%s' "$METRICS" | sort -u)
REQUESTED=$(jq -cn --arg projects "$METRICS" '$projects | split("\n") | map(select(length > 0))')

PERMISSIONS='["resourcemanager.projects.setIamPolicy"]'
if [ "$UNDO" = 0 ]; then
  PERMISSIONS=$(jq -c '. + [
    "iam.workloadIdentityPools.create", "iam.workloadIdentityPoolProviders.create",
    "bigquery.datasets.create", "bigquery.jobs.create", "serviceusage.services.enable"
  ]' <<< "$PERMISSIONS")
fi
check_permissions "https://cloudresourcemanager.googleapis.com/v1/projects/$PROJECT:testIamPermissions" "$PERMISSIONS" "$PROJECT"

ACL_GET='accessPolicyVersion=3&datasetView=ACL'
ACL_PATCH='accessPolicyVersion=3&updateMode=UPDATE_ACL'
if [ "$UNDO" = 0 ]; then
  if ! retry_request GET "$EXPORT_URL?datasetView=METADATA"; then
    http_error
    die 3 "Could not read the location of $PROJECT.$EXPORT_DS."
  fi
  LOC=$(jq -r '.location // empty' "$WORK/reply")
  [[ "$LOC" =~ $LOCATION_RE ]] || die 3 "Could not read the location of $PROJECT.$EXPORT_DS."
  if [ -n "$EXPECT_LOCATION" ] &&
    [ "$(printf '%s' "$LOC" | tr '[:upper:]' '[:lower:]')" != "$(printf '%s' "$EXPECT_LOCATION" | tr '[:upper:]' '[:lower:]')" ]; then
    die 6 "The billing export location $LOC differs from the expected location $EXPECT_LOCATION."
  fi
  set_view_names
  [ "$VIEW_DS" != "$EXPORT_DS" ] || die 6 "The export and the Ottto view need different datasets."
  check_permissions "$TABLE_URL:testIamPermissions" '["bigquery.tables.getData"]' "$TABLE"
  if ! retry_request GET "$EXPORT_URL?$ACL_GET"; then
    http_error
    die 3 "Could not check your access on $PROJECT.$EXPORT_DS."
  fi
fi
VIEW_ENTRY=$(jq -Scn --arg p "$PROJECT" --arg d "$VIEW_DS" --arg v "$VIEW_ID" \
  '{view:{projectId:$p,datasetId:$d,tableId:$v}}')

# Add or remove the authorized view on the billing export dataset.
acl_mutate() {
  local dataset_url=$1 action=$2 entry=$3 etag changed delay
  for delay in 1 2 4 0; do
    if ! retry_request GET "$dataset_url?$ACL_GET"; then
      if [ "$UNDO" = 1 ] && [ "$HTTP_STATUS" = 404 ]; then return 0; fi
      http_error
      die 5 "Could not read the dataset access list."
    fi
    etag=$(jq -r '.etag | strings' "$WORK/reply")
    [[ -n "$etag" && "$etag" != *[$'\r\n']* ]] || die 5 "Google did not return a dataset etag."
    acl_entries
    if grep -Fxq -- "$entry" "$WORK/acl.entries"; then
      [ "$action" = remove ] || return 0
    else
      [ "$action" = add ] || return 0
    fi
    changed=$(jq -c --argjson entry "$entry" --arg action "$action" '
      (.access // []) as $access
      | {access: (if $action == "add" then $access + [$entry] else $access - [$entry] end)}
    ' "$WORK/reply")
    if retry_request PATCH "$dataset_url?$ACL_PATCH" "$changed" "$etag"; then
      break
    fi
    if [ "$UNDO" = 1 ] && [ "$HTTP_STATUS" = 404 ]; then return 0; fi
    if [ "$HTTP_STATUS" != 412 ] || [ "$delay" = 0 ]; then
      http_error
      die 5 "Could not change the dataset access list."
    fi
    sleep "$delay"
  done
  if ! retry_request GET "$dataset_url?$ACL_GET"; then
    if [ "$UNDO" = 1 ] && [ "$HTTP_STATUS" = 404 ]; then return 0; fi
    http_error
    die 5 "Could not verify the dataset access change."
  fi
  acl_entries
  if grep -Fxq -- "$entry" "$WORK/acl.entries"; then
    [ "$action" = add ] || die 5 "Google kept the dataset access entry."
  else
    [ "$action" = remove ] || die 5 "Google did not keep the dataset access entry."
  fi
}

acl_entries() {
  jq -Sc '(.access // []) | if type == "array" then .[] else error("invalid access list") end' \
    "$WORK/reply" > "$WORK/acl.entries" 2>/dev/null || die 5 "Could not read the dataset access list."
}

pool() {
  local action=$1; shift
  gc iam workload-identity-pools "$action" "$POOL" --location=global --project="$PROJECT" "$@"
}
provider() {
  local action=$1; shift
  gc iam workload-identity-pools providers "$action" "$PROVIDER" \
    --workload-identity-pool="$POOL" --location=global --project="$PROJECT" "$@"
}
not_found() {
  case "$1" in
    *NOT_FOUND*|*[Nn]ot\ found*|*does\ not\ exist*|*doesn\'t\ exist*|*already\ deleted*) return 0 ;;
  esac
  return 1
}
gc_read() {
  GC_OUTPUT=$("$@" 2>"$WORK/gcloud.error")
}
gc_write() {
  local out
  # Successful IAM calls may return a full policy.
  out=$("$@" 2>&1) && return 0
  if [ "$UNDO" = 1 ] && not_found "$out"; then return 0; fi
  return 1
}
retry_gc_write() {
  local delay
  for delay in 5 10 20 0; do
    if gc_write "$@"; then return 0; fi
    [ "$delay" != 0 ] || return 1
    sleep "$delay"
  done
}

query() {
  local body job delay
  body=$(jq -cn --arg sql "$1" --arg loc "$LOC" '{query:$sql,location:$loc,useLegacySql:false}')
  request POST "$BQ_PROJECT/queries" "$body" || return 1
  if jq -e '.jobComplete == true and ((.errors // []) | length == 0)' "$WORK/reply" >/dev/null; then
    return 0
  fi
  # jobs.get reports the final error, unlike the warnings in jobs.query.
  job=$(jq -r '.jobReference.jobId // empty' "$WORK/reply")
  if [[ "$job" =~ ^[A-Za-z0-9_-]+$ ]]; then
    for delay in 1 2 4 8 0; do
      if retry_request GET "$BQ_PROJECT/jobs/$job?location=$LOC" &&
        jq -e '.status.state == "DONE"' "$WORK/reply" >/dev/null; then
        HTTP_REASON=$(jq -r '.status.errorResult.reason // empty' "$WORK/reply")
        if [ -z "$HTTP_REASON" ]; then
          jq -e '.status.errorResult == null' "$WORK/reply" >/dev/null
          return
        fi
        if [ "$HTTP_REASON" = notFound ]; then HTTP_STATUS=404; fi
        return 1
      fi
      [ "$delay" != 0 ] || break
      sleep "$delay"
    done
  fi
  HTTP_STATUS=000 HTTP_REASON=''
  return 1
}
retry_query() {
  local delay
  for delay in 5 10 20 0; do
    if query "$1"; then return 0; fi
    if [ "$UNDO" = 1 ]; then
      [ "$HTTP_STATUS" != 404 ] || return 0
      http_retryable || return 1
    fi
    [ "$delay" != 0 ] || return 1
    sleep "$delay"
  done
}

view_matches() {
  jq -e --arg query "$VIEW_SQL" --arg pin "$PIN26" '
    .type == "VIEW" and .view.query == $query and .view.useLegacySql == false and
    .labels.ottto_creator_pin == $pin
  ' "$WORK/reply" >/dev/null 2>&1
}

# A missing object supplies no ownership evidence. Every object that remains must
# independently match, so interrupted apply and undo can resume safely.
undo_state() {
  local pool_name="projects/$NUM/locations/global/workloadIdentityPools/$POOL"
  local providers provider_present=0
  UNDO_VIEW=0 UNDO_POOL=0 UNDO_PROVIDER=0 UNDO_DATASET=0

  if retry_request GET "$VIEW_URL"; then
    view_matches || return 1
    UNDO_VIEW=1
  elif [ "$HTTP_STATUS" != 404 ]; then
    return 1
  fi

  if gc_read pool describe --format=json; then
    jq -e --arg name "$pool_name" --arg description "$POOL_DESCRIPTION" \
      '.name == $name and .description == $description and (.state == "ACTIVE" or .state == "DELETED")' \
      >/dev/null 2>&1 <<< "$GC_OUTPUT" || return 1
    if jq -e '.state == "ACTIVE"' >/dev/null <<< "$GC_OUTPUT"; then UNDO_POOL=1; fi
    if gc_read provider describe --format=json; then
      jq -e --arg condition "$CONDITION" --arg name "$pool_name/providers/$PROVIDER" \
        '.name == $name and .attributeCondition == $condition and (.state == "ACTIVE" or .state == "DELETED")' \
        >/dev/null 2>&1 <<< "$GC_OUTPUT" || return 1
      provider_present=1
      if [ "$UNDO_POOL" = 1 ] && jq -e '.state == "ACTIVE"' >/dev/null <<< "$GC_OUTPUT"; then
        UNDO_PROVIDER=1
      fi
    elif ! not_found "$(cat "$WORK/gcloud.error")"; then
      return 1
    fi
    if [ "$UNDO_POOL" = 1 ]; then
      providers=$(gc iam workload-identity-pools providers list --workload-identity-pool="$POOL" \
        --location=global --project="$PROJECT" --show-deleted --format='value(name.basename())' 2>/dev/null) \
        || return 1
      if [ "$provider_present" = 1 ]; then
        [ "$providers" = "$PROVIDER" ] || return 1
      else
        [ -z "$providers" ] || return 1
      fi
    fi
  elif ! not_found "$(cat "$WORK/gcloud.error")"; then
    return 1
  fi

  if retry_request GET "$VIEW_DS_URL?datasetView=METADATA"; then
    if jq -e --arg pin "$PIN26" '.labels.ottto_creator_pin == $pin' "$WORK/reply" >/dev/null 2>&1; then
      jq -e --arg loc "$LOC" '(.location | ascii_downcase) == ($loc | ascii_downcase)' \
        "$WORK/reply" >/dev/null 2>&1 || return 1
      UNDO_DATASET=1
      # An owned dataset may now be shared. Retain it if it contains any
      # object other than the view being removed in this invocation.
      retry_request GET "$VIEW_DS_URL/tables?maxResults=2" || return 1
      if ! jq -e --arg view "$VIEW_ID" '(.nextPageToken == null) and all(.tables[]?; .tableReference.tableId == $view)' \
        "$WORK/reply" >/dev/null 2>&1; then
        UNDO_DATASET=0
      fi
      if [ "$UNDO_DATASET" = 1 ]; then
        local objects
        for objects in models routines; do
          retry_request GET "$VIEW_DS_URL/$objects?maxResults=1" || return 1
          if ! jq -e --arg objects "$objects" '(.nextPageToken == null) and ((.[$objects] // []) == [])' \
            "$WORK/reply" >/dev/null 2>&1; then
            UNDO_DATASET=0
          fi
        done
      fi
    fi
  elif [ "$HTTP_STATUS" != 404 ]; then
    return 1
  fi
  # Without the view or an active pool, a leftover grant needs manual cleanup.
  if [ "$UNDO_VIEW$UNDO_POOL" = 00 ]; then undo_grants_absent || return 1; fi
  return 0
}

project_binding_absent() {
  gc_read gc projects get-iam-policy "$1" --format=json || return 1
  jq -e --arg role "$2" --arg member "$MEMBER" '
    ((.bindings // []) | type == "array") and
    (any(.bindings[]?; .role == $role and any(.members[]?; . == $member)) | not)
  ' >/dev/null 2>&1 <<< "$GC_OUTPUT"
}

undo_grants_absent() {
  local p
  if retry_request GET "$EXPORT_URL?$ACL_GET"; then
    jq -e --argjson entry "$VIEW_ENTRY" '
      ((.access // []) | type == "array") and (any(.access[]?; . == $entry) | not)
    ' "$WORK/reply" >/dev/null 2>&1 || return 1
  elif [ "$HTTP_STATUS" != 404 ]; then
    return 1
  fi
  project_binding_absent "$PROJECT" roles/bigquery.jobUser || return 1
  for p in $METRICS; do
    project_binding_absent "$p" "projects/$p/roles/$METRICS_ROLE" || return 1
  done
}

revoke_view_grant() {
  local granted
  if ! retry_request POST "$VIEW_URL:getIamPolicy" '{"options":{"requestedPolicyVersion":3}}'; then
    [ "$HTTP_STATUS" = 404 ] && return 0
    die 5 "Could not check the grants on $VIEW."
  fi
  granted=$(jq -r --arg member "$MEMBER" '
    (.bindings // []) |
    if type == "array" then
      any(.[]; .role == "roles/bigquery.dataViewer" and (.condition == null) and
        any(.members[]?; . == $member))
    else error("invalid bindings")
    end
  ' "$WORK/reply" 2>/dev/null) || die 5 "Could not read the grants on $VIEW."
  if [ "$granted" = true ]; then
    retry_query "REVOKE \`roles/bigquery.dataViewer\` ON VIEW \`$VIEW\` FROM \"$MEMBER\"" \
      || die 5 "Could not remove BigQuery Data Viewer on $VIEW."
  fi
}

undo() {
  local p unresolved=''
  # Approve all remaining ownership before the first permission change.
  undo_state || refuse_undo
  if [ "$UNDO_VIEW$UNDO_POOL$UNDO_DATASET" = 000 ]; then
    say "Nothing is left to undo for $VIEW."
    if [ "$JSON" = 1 ]; then printf '%s\n' '{"undone":true}'; fi
    return
  fi

  say "Ottto will remove setup for $VIEW as $ACCT."
  confirm
  EXIT_STAGE=5
  if [ "$UNDO_VIEW$UNDO_POOL" != 00 ]; then
    acl_mutate "$EXPORT_URL" remove "$VIEW_ENTRY"
    if [ "$UNDO_VIEW" = 1 ]; then revoke_view_grant; fi
    retry_gc_write gc projects remove-iam-policy-binding "$PROJECT" --member="$MEMBER" \
      --role=roles/bigquery.jobUser --condition=None || die 5 "Could not remove BigQuery Job User on $PROJECT."
    for p in $METRICS; do
      if ! retry_gc_write gc projects remove-iam-policy-binding "$p" --member="$MEMBER" \
        --role="projects/$p/roles/$METRICS_ROLE" --condition=None; then
        unresolved+=" $p"
        say "Could not remove the Monitoring binding for $MEMBER (role $METRICS_ROLE) in $p. Remove it by hand."
      fi
    done
  fi
  if [ "$UNDO_PROVIDER" = 1 ]; then
    retry_gc_write provider delete --quiet || die 5 "Could not delete provider $PROVIDER."
  fi
  if [ "$UNDO_POOL" = 1 ]; then
    retry_gc_write pool delete --quiet || die 5 "Could not delete the identity pool $POOL."
  fi
  if [ "$UNDO_VIEW" = 1 ] && ! retry_request DELETE "$VIEW_URL" && [ "$HTTP_STATUS" != 404 ]; then
    http_error
    die 5 "Could not remove $VIEW."
  fi
  if [ "$UNDO_DATASET" = 1 ]; then
    if ! retry_request DELETE "$VIEW_DS_URL?deleteContents=false" && [ "$HTTP_STATUS" != 404 ]; then
      http_error
      die 5 "Could not remove $PROJECT.$VIEW_DS. If it is now shared, leave it in place."
    fi
  fi
  if [ -n "$unresolved" ]; then
    die 5 "Check and remove any remaining Monitoring bindings for $MEMBER (role $METRICS_ROLE) in:$unresolved"
  fi
  say "Removed Ottto access. Shared resources and Google APIs stay in place."
  if [ "$JSON" = 1 ]; then printf '%s\n' '{"undone":true}'; fi
}
IFS= read -r -d '' VIEW_SQL <<'OTTTO_VIEW_SQL' || true
SELECT
  _PARTITIONTIME AS pt,
  billing_account_id,
  usage_start_time,
  STRUCT(service.id AS id, service.description AS description) AS service,
  seller_name,
  STRUCT(project.id AS id) AS project,
  STRUCT(sku.id AS id, sku.description AS description) AS sku,
  ARRAY(SELECT AS STRUCT l.key, l.value FROM UNNEST(labels) AS l
        WHERE l.key IN ('team', 'project', 'cost_center')) AS labels,
  cost,
  currency_conversion_rate,
  ARRAY(SELECT AS STRUCT c.amount FROM UNNEST(credits) AS c) AS credits,
  STRUCT(usage.amount AS amount, usage.unit AS unit) AS usage,
  STRUCT(price.pricing_unit_quantity AS pricing_unit_quantity) AS price
FROM `__EXPORT_TABLE__`
WHERE (service.description = 'Vertex AI' OR (
        service.id = 'C7E2-9256-1C43'
        OR (
          seller_name IS NOT NULL AND seller_name != 'Google'
          AND REGEXP_CONTAINS(LOWER(seller_name), r'^(anthropic|mistral|ai21|xai|x\.ai|meta platforms|openai)\b')
          AND REGEXP_CONTAINS(service.description, r'(?i)\b(Claude|Mistral|Codestral|Jamba|Llama|Muse|Grok)\b')
        )
      ))
  AND billing_account_id = '__BILLING_ACCOUNT__'
OTTTO_VIEW_SQL
VIEW_SQL=${VIEW_SQL%$'\n'}
VIEW_SQL=${VIEW_SQL//__EXPORT_TABLE__/$TABLE}
VIEW_SQL=${VIEW_SQL//__BILLING_ACCOUNT__/$BILLING_ACCOUNT}
if [ "$UNDO" = 1 ]; then undo; exit 0; fi

dataset_state() {
  if retry_request GET "$VIEW_DS_URL?datasetView=METADATA"; then
    jq -e '.labels.ottto_creator_pin | strings | test("^[a-z2-7]{26}$") and length == 26' "$WORK/reply" >/dev/null 2>&1 \
      || die 6 "Dataset $VIEW_DS exists and was not created by Ottto, so ask its owner to rename or remove it, then run again."
    jq -e --arg loc "$LOC" '(.location | ascii_downcase) == ($loc | ascii_downcase)' "$WORK/reply" >/dev/null 2>&1 \
      || die 6 "Dataset $VIEW_DS is in a different location."
    DATASET_STATE=present
  elif [ "$HTTP_STATUS" = 404 ]; then
    DATASET_STATE=missing
  else
    http_error
    die "$EXIT_STAGE" "Could not check dataset $VIEW_DS."
  fi
}
view_state() {
  if retry_request GET "$VIEW_URL"; then
    if view_matches; then
      VIEW_STATE=matches
    else
      VIEW_STATE=differs
    fi
  elif [ "$HTTP_STATUS" = 404 ]; then
    VIEW_STATE=missing
  else
    http_error
    die "$EXIT_STAGE" "Could not check view $VIEW."
  fi
}

scan_leftovers() {
  LEGACY_PROVIDER_COUNT=null
  RAW_TABLE_BINDINGS=null
  if gc_read gc iam workload-identity-pools providers list --workload-identity-pool=ottto \
    --location=global --project="$PROJECT" --format=json; then
    LEGACY_PROVIDER_COUNT=$(jq -c 'if type == "array" then length else null end' <<< "$GC_OUTPUT" 2>/dev/null) \
      || LEGACY_PROVIDER_COUNT=null
    LEGACY_PROVIDER_COUNT=${LEGACY_PROVIDER_COUNT:-null}
  elif not_found "$(cat "$WORK/gcloud.error")"; then
    LEGACY_PROVIDER_COUNT=0
  fi
  if retry_request POST "$TABLE_URL:getIamPolicy" '{"options":{"requestedPolicyVersion":3}}'; then
    RAW_TABLE_BINDINGS=$(jq -c --arg subject "/subject/arn:aws:sts::$AWS_ACCOUNT:assumed-role/ottto-gcp-connector/" '
      any(.bindings[]?.members[]?; contains($subject))
    ' "$WORK/reply" 2>/dev/null) || RAW_TABLE_BINDINGS=null
    RAW_TABLE_BINDINGS=${RAW_TABLE_BINDINGS:-null}
  fi
}
print_plan() {
  say "Ottto will set up read-only access in $PROJECT as $ACCT."
  say "It turns on Google APIs, sets up an identity pool and grants BigQuery Job User in $PROJECT."
  say "It uses dataset $VIEW_DS and view $VIEW_ID."
  say "Only project owners, and you if you created it, can see this dataset."
  say "Ottto can read a view of your Vertex AI costs and of partner models (Claude, Mistral, Codestral, Jamba, Llama, Muse, Grok) bought through Google Cloud Marketplace from Anthropic, Mistral, AI21, xAI or Meta."
  say "It covers every project on billing account $BILLING_ACCOUNT, now and later. The view has 13 columns and 3 labels. Nothing else in BigQuery."
  say "Ottto shows your Vertex AI costs and your partner models bought through Google Cloud Marketplace (for example Claude)."
  if [ -n "$METRICS" ]; then
    say "Ottto can read Cloud Monitoring numbers in $(jq -r 'join(", ")' <<< "$REQUESTED")."
    say "Google can't limit this to AI metrics. Ottto reads only Vertex AI token and request counts."
  fi
  if [ "$RAW_TABLE_BINDINGS" = true ] || { [ "$LEGACY_PROVIDER_COUNT" != null ] && [ "$LEGACY_PROVIDER_COUNT" -gt 0 ]; }; then
    say "Other Ottto access exists in this project. It may allow reading the whole billing table until it is removed. Use Disconnect on the Ottto page for that connection."
  fi
}
precheck_metrics_roles() {
  local p need
  for p in $METRICS; do
    need=''
    if gc_read gc iam roles describe "$METRICS_ROLE" --project="$p" --format=json; then
      jq -e --arg perm "$METRICS_PERMISSION" '.includedPermissions == [$perm]' >/dev/null 2>&1 <<< "$GC_OUTPUT" \
        || die 6 "An Ottto role in $p was changed. Remove or fix it, then run again. Nothing changed."
      jq -e '.deleted == true' >/dev/null 2>&1 <<< "$GC_OUTPUT" && need='["iam.roles.undelete"]'
    elif not_found "$(cat "$WORK/gcloud.error")"; then
      need='["iam.roles.create"]'
    fi
    # The role is made or restored in each usage project, so that right is checked
    # there, before any change. A role that could not be read is left to the grant step.
    if [ -n "$need" ] && [ "$PLAN" = 0 ]; then
      check_permissions "https://cloudresourcemanager.googleapis.com/v1/projects/$p:testIamPermissions" "$need" "$p"
    fi
  done
}
# BigQuery may list the person who created the dataset as an owner. Only accept
# the account running this setup, which already owns the billing export.
check_dataset_acl() {
  if ! retry_request GET "$VIEW_DS_URL?$ACL_GET"; then
    http_error
    die 5 "Could not check who can access $VIEW_DS."
  fi
  jq -e --arg me "$ACCT" '
    (.access | type == "array") and
    all(.access[]; .role == "OWNER" and (.specialGroup == "projectOwners" or
      ((.userByEmail | type == "string") and (.userByEmail | ascii_downcase) == ($me | ascii_downcase))))
  ' "$WORK/reply" >/dev/null 2>&1 \
    || die 6 "Someone else can read $VIEW_DS. Remove them, then run again."
}

check_view_policy() {
  local safe
  if ! retry_request POST "$VIEW_URL:getIamPolicy" '{"options":{"requestedPolicyVersion":3}}'; then
    die 5 "Could not check the grants on $VIEW."
  fi
  safe=$(jq -r --arg member "$MEMBER" '
    if type != "object" or (has("bindings") and (.bindings | type != "array")) then
      error("invalid policy")
    else
      all(.bindings[]?;
        .role == "roles/bigquery.dataViewer" and (has("condition") | not) and
        (.members | type == "array") and all(.members[]; . == $member))
    end
  ' "$WORK/reply" 2>/dev/null) || die 5 "Could not read the grants on $VIEW."
  case "$safe" in
    true) ;;
    false) die 6 "Someone else can read $VIEW. Remove them, then run again." ;;
    *) die 5 "Could not read the grants on $VIEW." ;;
  esac
}

scan_leftovers
print_plan
precheck_metrics_roles
if [ "$PLAN" = 0 ]; then EXIT_STAGE=5; fi
dataset_state
VIEW_STATE=missing
if [ "$DATASET_STATE" = present ]; then
  check_dataset_acl
  view_state
  case "$VIEW_STATE" in
    matches) check_view_policy ;;
    differs) die 6 "View $VIEW differs from this setup. Start a new connection." ;;
  esac
fi
EXIT_STAGE=3
if [ "$PLAN" = 1 ]; then
  if [ "$JSON" = 1 ]; then
    jq -cn --arg project "$PROJECT" --arg number "$NUM" --arg table "$TABLE" --arg location "$LOC" \
      --arg dataset "$VIEW_DS" --arg view "$VIEW" --arg pool "$POOL" --arg provider "$PROVIDER" \
      --arg member "$MEMBER" --arg account "$ACCT" --argjson requested "$REQUESTED" \
      --arg dataset_state "$DATASET_STATE" --arg view_state "$VIEW_STATE" \
      --argjson legacy_providers "$LEGACY_PROVIDER_COUNT" --argjson raw_bindings "$RAW_TABLE_BINDINGS" '
      {
        target: {project_id:$project, project_number:$number, billing_export_table:$table,
          location:$location, dataset_id:$dataset, billing_view:$view, pool_id:$pool,
          provider_id:$provider, member:$member},
        gcloud_account:$account, metrics_requested:$requested,
        actions: (["enable_apis", "ensure_dataset", "ensure_view", "authorize_view",
          "ensure_pool", "ensure_provider", "grant_view_reader", "grant_job_user"] +
          (if $requested == [] then [] else ["grant_metrics_reader"] end)),
        state:{dataset:$dataset_state, view:$view_state},
        leftovers:{legacy_provider_count:$legacy_providers, raw_table_bindings:$raw_bindings}
      }'
  fi
  exit 0
fi

ensure_dataset() {
  local body
  dataset_state
  if [ "$DATASET_STATE" = missing ]; then
    body=$(jq -cn --arg p "$PROJECT" --arg d "$VIEW_DS" --arg loc "$LOC" --arg pin "$PIN26" '
      {datasetReference:{projectId:$p,datasetId:$d},location:$loc,labels:{ottto_creator_pin:$pin},
        description:"Ottto read-only access. Each view inside belongs to one Ottto connection. Only project owners and its creator can see it.",
        access:[{role:"OWNER",specialGroup:"projectOwners"}]}')
    if request POST "$BQ_PROJECT/datasets?accessPolicyVersion=3" "$body"; then
      check_dataset_acl
      return
    elif [ "$HTTP_STATUS" != 409 ]; then
      http_error
      die 5 "Could not create dataset $VIEW_DS."
    fi
    dataset_state
    [ "$DATASET_STATE" = present ] || die 5 "Could not check the dataset after a concurrent create."
  fi
  check_dataset_acl
}

ensure_view() {
  local body
  view_state
  if [ "$VIEW_STATE" = missing ]; then
    body=$(jq -cn --arg p "$PROJECT" --arg d "$VIEW_DS" --arg v "$VIEW_ID" --arg sql "$VIEW_SQL" --arg p8 "$P8" --arg pin "$PIN26" '
      {tableReference:{projectId:$p,datasetId:$d,tableId:$v},view:{query:$sql,useLegacySql:false},
        description:"Ottto script v4, connection \($p8): cost rows for Vertex AI and AI partner models bought through Google Cloud Marketplace, 13 columns.",
        labels:{ottto:"v4",ottto_creator_pin:$pin}}')
    if ! request POST "$VIEW_DS_URL/tables" "$body" && [ "$HTTP_STATUS" != 409 ]; then
      http_error
      die 5 "Could not create view $VIEW."
    fi
    view_state
  fi
  case "$VIEW_STATE" in
    matches) ;;
    differs) die 6 "View $VIEW differs from this setup. Start a new connection." ;;
    *) die 5 "Could not read back view $VIEW." ;;
  esac
}

# shellcheck disable=SC2016 # jq reads $account and $condition
PROVIDER_MATCH='.aws.accountId == $account and .attributeMapping == {"google.subject":"assertion.arn"} and
  .attributeCondition == $condition and .disabled != true'
list_providers() {
  gc iam workload-identity-pools providers list --workload-identity-pool="$POOL" \
    --location=global --project="$PROJECT" --show-deleted --format='value(name.basename())' 2>/dev/null
}
check_setup_pool() {
  jq -e --arg description "$POOL_DESCRIPTION" \
    '.description == $description and (.state == "ACTIVE" or .state == "DELETED") and .disabled != true' \
    >/dev/null 2>&1 <<< "$GC_OUTPUT" \
    || die 6 "The identity pool $POOL does not match this setup or is disabled. Start a new connection."
}
precheck_identity() {
  local providers
  if ! gc_read pool describe --format=json; then
    not_found "$(cat "$WORK/gcloud.error")" && return 0
    die 3 "Could not check the identity pool $POOL."
  fi
  check_setup_pool
  providers=$(list_providers) || die 3 "Could not list identity providers in $POOL."
  if [ -n "$providers" ] && [ "$providers" != "$PROVIDER" ]; then
    die 6 "The identity pool $POOL must contain only this setup's provider. Start a new connection."
  fi
  if gc_read provider describe --format=json; then
    jq -e --arg account "$AWS_ACCOUNT" --arg condition "$CONDITION" \
      "$PROVIDER_MATCH and "'(.state == "ACTIVE" or .state == "DELETED")' >/dev/null 2>&1 <<< "$GC_OUTPUT" \
      || die 6 "The Ottto sign-in differs from this setup. Start a new connection."
  elif [ -n "$providers" ] || ! not_found "$(cat "$WORK/gcloud.error")"; then
    die 3 "Could not check the Ottto sign-in."
  fi
}

# A just-created or restored pool or provider can take a few seconds to show.
# Returns 0 when the description passes the check, 1 when it never could be read,
# 2 when it was read but did not pass.
verify_identity() {
  local kind=$1 check=$2 delay info='' read_ok=0
  for delay in 5 10 20 0; do
    if info=$("$kind" describe --format=json 2>/dev/null); then
      read_ok=1
      jq -e --arg account "$AWS_ACCOUNT" --arg condition "$CONDITION" --arg description "$POOL_DESCRIPTION" "$check" \
        >/dev/null 2>&1 <<< "$info" && return 0
    fi
    [ "$delay" != 0 ] && sleep "$delay"
  done
  [ "$read_ok" = 1 ] && return 2
  return 1
}
ensure_identity() {
  local state providers delay
  if gc_read pool describe --format=json; then
    check_setup_pool
    if jq -e '.state == "DELETED"' >/dev/null <<< "$GC_OUTPUT"; then
      gc_write pool undelete --quiet || die 5 "Could not restore the identity pool $POOL."
    fi
  elif not_found "$(cat "$WORK/gcloud.error")"; then
    gc_write pool create --display-name=Ottto --description="$POOL_DESCRIPTION" \
      || die 5 "Could not create the identity pool $POOL."
  else
    die 5 "Could not check the identity pool $POOL."
  fi
  verify_identity pool '.description == $description and .state == "ACTIVE" and .disabled != true' \
    || case $? in
      1) die 5 "Could not verify the identity pool $POOL." ;;
      *) die 6 "The identity pool $POOL does not match this setup or is inactive. Start a new connection." ;;
    esac

  if gc_read provider describe --format=json; then
    state=$(jq -r '.state' <<< "$GC_OUTPUT")
    case "$state" in
      ACTIVE) ;;
      DELETED) gc_write provider undelete --quiet || die 5 "Could not restore the Ottto sign-in." ;;
      *) die 6 "The Ottto sign-in is in an unexpected state. Start a new connection." ;;
    esac
  elif not_found "$(cat "$WORK/gcloud.error")"; then
    gc_write provider create-aws --account-id="$AWS_ACCOUNT" --attribute-mapping=google.subject=assertion.arn \
      --attribute-condition="$CONDITION" || die 5 "Could not create the Ottto sign-in."
  else
    die 5 "Could not check the Ottto sign-in."
  fi
  verify_identity provider "$PROVIDER_MATCH and "'.state == "ACTIVE"' || case $? in
    1) die 5 "Could not verify the Ottto sign-in." ;;
    *) die 6 "The Ottto sign-in differs from this setup. Start a new connection." ;;
  esac
  for delay in 5 10 20 0; do
    providers=$(list_providers) || providers=''
    [ "$providers" = "$PROVIDER" ] && return 0
    # Another provider in the pool is a refusal; a list without ours yet is Google catching up.
    if [ -n "$(printf '%s\n' "$providers" | awk -v own="$PROVIDER" 'NF && $0 != own')" ]; then
      die 6 "The identity pool $POOL must contain only this setup's provider. Start a new connection."
    fi
    [ "$delay" != 0 ] && sleep "$delay"
  done
  die 5 "Could not list identity providers in $POOL."
}

ensure_metrics_role() {
  local p=$1
  if gc_read gc iam roles describe "$METRICS_ROLE" --project="$p" --format=json; then
    # Checked before any change too (precheck_metrics_roles); a role changed
    # since then skips this project instead of stopping a half-made setup.
    jq -e --arg perm "$METRICS_PERMISSION" '.includedPermissions == [$perm]' >/dev/null 2>&1 <<< "$GC_OUTPUT" \
      || return 1
    if jq -e '.deleted == true' >/dev/null <<< "$GC_OUTPUT"; then
      gc_write gc iam roles undelete "$METRICS_ROLE" --project="$p" --quiet || return 1
    fi
  elif not_found "$(cat "$WORK/gcloud.error")"; then
    gc_write gc iam roles create "$METRICS_ROLE" --project="$p" --title="Ottto metrics reader" \
      --permissions="$METRICS_PERMISSION" --stage=GA || return 1
  else
    return 1
  fi
}

precheck_identity
confirm
APPLYING=1 EXIT_STAGE=5
say "Turning on Google APIs..."
gc_write gc services enable iam.googleapis.com sts.googleapis.com bigquery.googleapis.com --project="$PROJECT" \
  || die 5 "Could not turn on Google APIs in $PROJECT."
READY=''
for p in $METRICS; do
  if gc_write gc services enable monitoring.googleapis.com --project="$p"; then
    READY+="$p"$'\n'
  else
    say "Note: Could not turn on Cloud Monitoring in $p. Spend still syncs."
  fi
done
ensure_dataset
ensure_view
check_view_policy
acl_mutate "$EXPORT_URL" add "$VIEW_ENTRY"
VIEW_AUTHORIZED=1
ensure_identity
say "Granting BigQuery Data Viewer on $VIEW..."
if ! retry_query "GRANT \`roles/bigquery.dataViewer\` ON VIEW \`$VIEW\` TO \"$MEMBER\""; then
  http_error
  die 5 "Could not grant BigQuery Data Viewer on the view."
fi
retry_gc_write gc projects add-iam-policy-binding "$PROJECT" --member="$MEMBER" \
  --role=roles/bigquery.jobUser --condition=None || die 5 "Could not grant BigQuery Job User on $PROJECT."
EFFECTIVE=''
for p in $METRICS; do
  if ensure_metrics_role "$p" && [[ $'\n'"$READY" == *$'\n'"$p"$'\n'* ]] &&
    retry_gc_write gc projects add-iam-policy-binding "$p" --member="$MEMBER" \
      --role="projects/$p/roles/$METRICS_ROLE" --condition=None; then
    EFFECTIVE+="$p"$'\n'
  else
    say "Note: Skipped usage numbers in $p. Spend still syncs."
  fi
done

BODY=$(jq -cn --arg project "$PROJECT" --arg number "$NUM" --arg table "$TABLE" --arg location "$LOC" \
  --arg view "$VIEW" --arg pool "$POOL" --arg provider "$PROVIDER" --argjson requested "$REQUESTED" \
  --arg effective "$EFFECTIVE" '
  {project_id:$project,project_number:$number,pool_id:$pool,provider_id:$provider,billing_export_table:$table,
    location:$location,script_version:"v4",billing_view:$view,metrics_requested:$requested,
    metrics_effective:($effective | split("\n") | map(select(length > 0)))}')
if [ -n "$DEST" ]; then
  case "$DEST" in /*) ;; *) DEST=./$DEST ;; esac
  if [ -d "$DEST" ] && [ ! -L "$DEST" ]; then die 5 "The result path is a directory."; fi
  RESULT_TMP=$(mktemp "${DEST%/*}/.ottto-result.XXXXXXXX") || die 5 "Could not create the result file."
  printf '%s\n' "$BODY" > "$RESULT_TMP" || die 5 "Could not write the result file."
  # BSD mv -h and GNU mv -T keep a symlink to a directory from redirecting the result.
  case "$OSTYPE" in
    darwin*) mv -fh -- "$RESULT_TMP" "$DEST" || die 5 "Could not save the result file." ;;
    *) mv -fT -- "$RESULT_TMP" "$DEST" || die 5 "Could not save the result file." ;;
  esac
  RESULT_TMP=''
  say "Done. Saved the result."
elif [ "$JSON" = 0 ]; then
  say "Done. Paste this code on the Ottto page:"
  printf 'OTTTO1.%s\n' "$(printf '%s' "$BODY" | base64 | tr -d '\n' | tr '+/' '-_' | tr -d '=')"
fi
if [ "$JSON" = 1 ]; then printf '%s\n' "$BODY"; fi
say "To remove it later, use Disconnect on the Ottto page and run the undo command it shows."

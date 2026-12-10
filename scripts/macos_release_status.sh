#!/usr/bin/env bash

# Typed status lines for release checks.
#
# The release workflow runs its tools through macos_quiet_step.sh, which
# discards their output, so a check that only writes a message fails without
# saying which check it was. Each release check therefore also reports one
# line to the file descriptor named by OTTTO_STATUS_FD (standard error when
# it is unset):
#
#   check: name=<check> result=<pass|fail|skipped|advisory-fail>[ reason=<token>][ detail=<token>]
#
# Every field is a fixed token chosen by the calling script. A value that is
# not a plain token is replaced, never printed, so no path, host name, signing
# identity or tool output can reach the job log through this line.

OTTTO_RELEASE_STATUS_TOKEN='^[a-z0-9][a-z0-9_+-]{0,255}$'

# ottto_release_status <check> <pass|fail|skipped|advisory-fail> [<reason>] [<detail>]
ottto_release_status() {
  local check="${1:-}" result="${2:-}" reason="${3:-}" detail="${4:-}"
  local fd="${OTTTO_STATUS_FD:-2}"
  local line
  [[ "$fd" =~ ^[0-9]$ ]] || fd=2
  [[ "$check" =~ $OTTTO_RELEASE_STATUS_TOKEN && "${#check}" -le 64 ]] || check="unnamed-check"
  case "$result" in
    pass | fail | skipped | advisory-fail) ;;
    *) result="fail" reason="invalid-result" detail="" ;;
  esac
  line="check: name=$check result=$result"
  if [[ -n "$reason" ]]; then
    [[ "$reason" =~ $OTTTO_RELEASE_STATUS_TOKEN ]] || reason="unprintable"
    line+=" reason=$reason"
  fi
  if [[ -n "$detail" ]]; then
    [[ "$detail" =~ $OTTTO_RELEASE_STATUS_TOKEN ]] || detail="unprintable"
    line+=" detail=$detail"
  fi
  # Reporting is best effort: a closed descriptor, a failed write or a reader
  # that went away never changes the result of the check being reported. The
  # write runs in a subshell so that a broken pipe ends only the write.
  if [[ "$fd" != 2 ]] && { true >&"$fd"; } 2>/dev/null; then
    (printf '%s\n' "$line" >&"$fd") 2>/dev/null || true
  else
    (printf '%s\n' "$line" >&2) || true
  fi
  return 0
}

# ottto_release_artifact_label <manifest kind>
# Prints the fixed label a status line carries for an artifact. A manifest's
# own value is data and is never printed.
ottto_release_artifact_label() {
  case "${1:-}" in
    macos_app) printf 'macos_app' ;;
    cli) printf 'cli' ;;
    daemon) printf 'daemon' ;;
    *) printf 'other' ;;
  esac
}

# ottto_release_option_value <option> [<value>]
# Exits 1 when an option was given without a value. The tools call this
# before reading the value: bash 3.2 exits 0 from a failed ${2:?...} once an
# EXIT trap is set, which would turn a usage error into a success.
ottto_release_option_value() {
  if [[ $# -lt 2 || -z "$2" ]]; then
    echo "${1:-option} requires a value" >&2
    exit 1
  fi
}

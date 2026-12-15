#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/macos_release_paths.sh
source "$SCRIPT_DIR/macos_release_paths.sh"
# shellcheck source=scripts/macos_release_archive.sh
source "$SCRIPT_DIR/macos_release_archive.sh"
# shellcheck source=scripts/macos_release_status.sh
source "$SCRIPT_DIR/macos_release_status.sh"
# shellcheck source=scripts/macos_run_with_timeout.sh
source "$SCRIPT_DIR/macos_run_with_timeout.sh"
# A failed run ends with one status line naming the phase it stopped in, so a
# failure outside the named checks is not anonymous. NOTARY_PHASE holds fixed
# names only. First command of every EXIT trap, so $? is the exit status.
NOTARY_PHASE="setup"
# Set right before each successful exit of this script.
NOTARY_DONE=false
NOTARY_EXIT_FORCED=false
notary_report_exit() {
  local rc=$?
  # bash 3.2 reports 0 here when an expansion error (an unset variable, say)
  # ends the script while an EXIT trap is set. A run that did not reach one of
  # its own successful exits has failed, whatever that status says.
  if [[ "$rc" -eq 0 && "$NOTARY_DONE" != "true" ]]; then
    rc=1
    NOTARY_EXIT_FORCED=true
  fi
  if [[ "$rc" -ne 0 ]]; then
    ottto_release_status notary-phase fail "$NOTARY_PHASE"
  fi
}
# Last command of every EXIT trap.
notary_finish_exit() {
  if [[ "$NOTARY_EXIT_FORCED" == "true" ]]; then
    exit 1
  fi
}
trap 'notary_report_exit; notary_finish_exit' EXIT

MANIFEST=""
KEYCHAIN_PROFILE="${OTTTO_NOTARY_PROFILE:-}"
NOTARY_WAIT_TIMEOUT="${OTTTO_NOTARY_WAIT_TIMEOUT:-}"
ARTIFACT_NAMES=()
ARTIFACT_KINDS=()
VALIDATE_ONLY="false"

usage() {
  cat <<'USAGE'
Usage: macos_notarize.sh --manifest <release-manifest.json> [options]

Submits every macOS artifact archive in the clean-slate release manifest to
Apple notarization, staples supported app bundles, validates Gatekeeper, and
updates notarized/gatekeeper flags only after validation succeeds.

Options:
  --timeout <duration>       Optional notarytool wait timeout, for example 30m
                             or 1h. Apple continues processing after a local
                             timeout.
  --artifact-name <name>     Submit only artifacts with this manifest name.
                             May be passed more than once.
  --artifact-kind <kind>     Submit only artifacts with this manifest kind,
                             for example cli or daemon. May be passed more
                             than once.
  --validate-only            Do not submit artifacts to Apple. Only staple
                             supported app artifacts, run Gatekeeper
                             assessment, and update manifest flags after those
                             local validations pass.
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --manifest)
      ottto_release_option_value "$@"
      MANIFEST="${2:?--manifest requires a value}"
      shift 2
      ;;
    --keychain-profile)
      ottto_release_option_value "$@"
      KEYCHAIN_PROFILE="${2:?--keychain-profile requires a value}"
      shift 2
      ;;
    --timeout)
      ottto_release_option_value "$@"
      NOTARY_WAIT_TIMEOUT="${2:?--timeout requires a value}"
      shift 2
      ;;
    --artifact-name)
      ottto_release_option_value "$@"
      ARTIFACT_NAMES+=("${2:?--artifact-name requires a value}")
      shift 2
      ;;
    --artifact-kind)
      ottto_release_option_value "$@"
      ARTIFACT_KINDS+=("${2:?--artifact-kind requires a value}")
      shift 2
      ;;
    --validate-only)
      VALIDATE_ONLY="true"
      shift
      ;;
    -h|--help)
      usage
      NOTARY_DONE=true
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$MANIFEST" || ( "$VALIDATE_ONLY" != "true" && -z "$KEYCHAIN_PROFILE" ) ]]; then
  usage >&2
  exit 2
fi

if [[ ! -f "$MANIFEST" ]]; then
  echo "Manifest does not exist: $MANIFEST" >&2
  exit 1
fi

# Release privacy gate. In the release workflow, or whenever a privacy policy
# is set, each archive is copied into a sealed folder, checked there, and only
# the sealed copy goes to notarytool. The marker list stays in this shell
# (never exported); only the gate reads it, through a pipe of its own.
PRIVACY_GATE="false"
if [[ -n "${OTTTO_RELEASE_PRIVACY_POLICY:-}" || "${GITHUB_WORKFLOW_REF:-}" == */.github/workflows/macos-stable-release.yml@* ]]; then
  PRIVACY_GATE="true"
fi
PRIVACY_MARKERS="${OTTTO_PRIVACY_MARKERS-}"
unset OTTTO_PRIVACY_MARKERS
PRIVACY_SEALED=""
PRIVACY_SEALS=0
# Fixed status lines (notary id/status, gate verdicts) go to OTTTO_STATUS_FD
# when macos_quiet_step.sh discards everything else; otherwise to stderr.
STATUS_FD="${OTTTO_STATUS_FD:-2}"
if [[ ! "$STATUS_FD" =~ ^[0-9]$ ]]; then
  echo "OTTTO_STATUS_FD must be a single-digit file descriptor" >&2
  exit 2
fi
if [[ "$PRIVACY_GATE" == "true" && "$VALIDATE_ONLY" != "true" ]]; then
  if [[ -z "$PRIVACY_MARKERS" && -z "${OTTTO_PRIVACY_MARKERS_STORE:-}" ]] || [[ -z "${OTTTO_PRIVACY_WORK:-}" ]]; then
    echo "The release privacy gate needs the marker list and OTTTO_PRIVACY_WORK" >&2
    exit 2
  fi
fi

require_command() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "Required command not found: $1" >&2
    exit 2
  }
}

require_command jq
require_command shasum
require_command xcrun
require_command codesign
require_command spctl
require_command perl

sha256_file() {
  shasum -a 256 "$1" | awk '{print $1}'
}

# privacy_seal <role> <source-folder> [gate options]
# Seals the role's fixed file from the folder and checks it; sets
# PRIVACY_SEALED to the sealed copy. Any finding or gap stops the release.
privacy_seal() {
  local role="$1" source="$2" rc=0
  shift 2
  PRIVACY_SEALS=$((PRIVACY_SEALS + 1))
  PRIVACY_SEALED="$OTTTO_PRIVACY_WORK/notary-$PRIVACY_SEALS-$role"
  local -a gate=(python3 -I "$SCRIPT_DIR/macos_privacy_gate.py" scan --profile notary --role "$role"
    --seal-from "$source" --root "$PRIVACY_SEALED" --state "$OTTTO_PRIVACY_WORK/state" "$@")
  # The gate's own diagnostics are fixed lines (stage, role, class, code, count).
  if [[ -n "$PRIVACY_MARKERS" ]]; then
    "${gate[@]}" --markers-fd 3 3< <(printf '%s' "$PRIVACY_MARKERS") >/dev/null 2>&"$STATUS_FD" || rc=$?
  else
    "${gate[@]}" --markers-store "$OTTTO_PRIVACY_MARKERS_STORE" >/dev/null 2>&"$STATUS_FD" || rc=$?
  fi
  if [[ "$rc" != 0 ]]; then
    echo "Release privacy gate refused $role (exit $rc); nothing was sent to Apple." >&"$STATUS_FD"
    exit 1
  fi
  case "$role" in
    app_notary_zip) PRIVACY_SEALED="$PRIVACY_SEALED/ottto-app-notary.zip" ;;
    app_dmg) PRIVACY_SEALED="$PRIVACY_SEALED/Ottto-macos-arm64.dmg" ;;
    cli_zip) PRIVACY_SEALED="$PRIVACY_SEALED/ottto-macos-arm64.zip" ;;
    service_zip) PRIVACY_SEALED="$PRIVACY_SEALED/ottto-service-macos-arm64.zip" ;;
  esac
}

# notary_label <archive>: a fixed label for a status line, never a path.
notary_label() {
  case "$(basename "$1")" in
    ottto-app-notary.zip|ottto-app-notary*.zip) printf 'app_notary_zip' ;;
    Ottto-macos-arm64.dmg) printf 'app_dmg' ;;
    ottto-macos-arm64.zip) printf 'cli_zip' ;;
    ottto-service-macos-arm64.zip) printf 'service_zip' ;;
    *) printf 'other' ;;
  esac
}

# notary_role <artifact-kind> <archive>: the gate role, only for the fixed name.
notary_role() {
  case "$1:$(basename "$2")" in
    macos_app:Ottto-macos-arm64.dmg) printf 'app_dmg' ;;
    cli:ottto-macos-arm64.zip) printf 'cli_zip' ;;
    daemon:ottto-service-macos-arm64.zip) printf 'service_zip' ;;
    *) return 1 ;;
  esac
}

# stapler_retry <staple|validate> <target> <fixed label for the status line>
stapler_retry() {
  local action="$1"
  local target="$2"
  local label="${3:-}"
  local attempt
  # Apple notary tickets can take minutes to propagate to the CDN after the
  # submission is Accepted; stapler exits with Error 73 until then. Default to
  # a ~6 minute retry window (19 sleeps of 20s) to ride that out.
  local max_attempts="${OTTTO_STAPLER_MAX_ATTEMPTS:-20}"
  local sleep_seconds="${OTTTO_STAPLER_RETRY_SECONDS:-20}"

  for attempt in $(seq 1 "$max_attempts"); do
    if xcrun stapler "$action" "$target" >/dev/null 2>&1; then
      ottto_release_status "stapler-$action" pass "" "$label"
      return 0
    fi
    if [[ "$attempt" -eq "$max_attempts" ]]; then
      break
    fi
    echo "stapler $action failed for $(basename "$target"); retrying in ${sleep_seconds}s ($attempt/$max_attempts)." >&2
    local wait_rc=0
    sleep "$sleep_seconds" || wait_rc=$?
    if [[ "$wait_rc" -ne 0 ]]; then
      ottto_release_status "stapler-$action" fail retry-wait "$label"
      return "$wait_rc"
    fi
  done

  echo "stapler $action failed for $(basename "$target") after $max_attempts attempt(s)." >&2
  ottto_release_status "stapler-$action" fail "" "$label"
  return 1
}

# A notarized bundle that has been launched (the packaged-app launch smoke does)
# carries com.apple.macl, and App Management then refuses writes from processes
# without that permission: the placeholder touch fails and stapler exits 73. A
# copy made without extended attributes was never launched and stays writable;
# the signature lives in the bundle's files, so the copy verifies unchanged.
replace_with_unlaunched_copy() {
  local app_bundle="$1"
  local fresh="${app_bundle}.staple-fresh"
  local launched="${app_bundle}.launched"

  rm -rf "$fresh" "$launched"
  ditto --noextattr --noacl "$app_bundle" "$fresh"
  mv "$app_bundle" "$launched"
  mv "$fresh" "$app_bundle"
  rm -rf "$launched"
  local verify_rc=0
  codesign --verify --strict --verbose=2 "$app_bundle" >/dev/null || verify_rc=$?
  if [[ "$verify_rc" -ne 0 ]]; then
    ottto_release_status unlaunched-copy-signature fail
    return "$verify_rc"
  fi
  ottto_release_status unlaunched-copy-signature pass
}

prepare_app_staple_target() {
  local app_bundle="$1"
  local ticket_path="$app_bundle/Contents/CodeResources"

  if [[ -d "$app_bundle/Contents" && ! -e "$ticket_path" ]]; then
    if ! touch "$ticket_path" 2>/dev/null; then
      if command -v xattr >/dev/null 2>&1; then
        xattr -d com.apple.provenance "$app_bundle" 2>/dev/null || true
        xattr -d com.apple.provenance "$app_bundle/Contents" 2>/dev/null || true
      fi
      if ! touch "$ticket_path" 2>/dev/null; then
        echo "App bundle refuses writes after launch; restaging an unlaunched copy for stapling." >&2
        replace_with_unlaunched_copy "$app_bundle"
        touch "$ticket_path"
      fi
    fi
  fi
}

gatekeeper_assessment_type() {
  local kind="$1"
  if [[ "$kind" == "macos_app" ]]; then
    printf 'execute'
  else
    printf 'install'
  fi
}

duration_seconds() {
  local duration="$1"
  local value suffix
  if [[ "$duration" =~ ^([0-9]+)([smh]?)$ ]]; then
    value="${BASH_REMATCH[1]}"
    suffix="${BASH_REMATCH[2]}"
  else
    echo "Invalid timeout duration: $duration" >&2
    return 2
  fi
  case "$suffix" in
    ""|s) printf '%s' "$value" ;;
    m) printf '%s' "$((value * 60))" ;;
    h) printf '%s' "$((value * 60 * 60))" ;;
  esac
}

attached_devices_for_image() {
  local image_path="$1"
  local command_timeout_seconds="${OTTTO_DISK_IMAGE_COMMAND_TIMEOUT_SECONDS:-30}"
  run_with_timeout "$command_timeout_seconds" hdiutil info | awk -v target="$image_path" '
    /^image-path[[:space:]]*:/ {
      current = $0
      sub(/^[^:]*:[[:space:]]*/, "", current)
      matched = (current == target)
      next
    }
    matched && /^[[:space:]]*\/dev\/disk[0-9]+[[:space:]]/ {
      print $1
      matched = 0
      next
    }
    /^=+$/ { matched = 0 }
  '
}

detach_image_if_attached() {
  local image_path="$1"
  local device devices detached="false"
  local command_timeout_seconds="${OTTTO_DISK_IMAGE_COMMAND_TIMEOUT_SECONDS:-30}"
  devices="$(attached_devices_for_image "$image_path")"
  while IFS= read -r device; do
    [[ -n "$device" ]] || continue
    echo "Detaching stale disk image attachment before notarization: $device" >&2
    if ! run_with_timeout "$command_timeout_seconds" hdiutil detach "$device" >/dev/null; then
      echo "Timed out detaching stale disk image attachment: $device" >&2
      return 1
    fi
    detached="true"
  done <<<"$devices"

  if [[ "$detached" == "true" ]] && [[ -n "$(attached_devices_for_image "$image_path")" ]]; then
    echo "Disk image remained attached after detach: $image_path" >&2
    return 1
  fi
}

notary_submit() {
  local archive="$1"
  local wait_seconds process_timeout_seconds
  local -a submit_args

  if [[ "$archive" == *.dmg ]]; then
    detach_image_if_attached "$archive"
  fi

  submit_args=(xcrun notarytool submit "$archive" --keychain-profile "$KEYCHAIN_PROFILE" --wait)
  if [[ -n "$NOTARY_WAIT_TIMEOUT" ]]; then
    submit_args+=(--timeout "$NOTARY_WAIT_TIMEOUT")
    wait_seconds="$(duration_seconds "$NOTARY_WAIT_TIMEOUT")"
    process_timeout_seconds="$((wait_seconds + 300))"
  else
    process_timeout_seconds="3900"
  fi
  process_timeout_seconds="${OTTTO_NOTARY_PROCESS_TIMEOUT_SECONDS:-$process_timeout_seconds}"
  if [[ ! "$process_timeout_seconds" =~ ^[1-9][0-9]*$ ]]; then
    echo "OTTTO_NOTARY_PROCESS_TIMEOUT_SECONDS must be a positive integer." >&2
    return 2
  fi

  # Print only Apple's submission id and status, each checked as a typed field,
  # never a whole line from notarytool.
  local output rc=0 id status
  output="$(run_with_timeout "$process_timeout_seconds" "${submit_args[@]}" 2>&1)" || rc=$?
  id="$(sed -nE 's/^[[:space:]]*id: ([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})[[:space:]]*$/\1/p' <<<"$output" | tail -n 1)"
  status="$(sed -nE 's/^[[:space:]]*status: (Accepted|Invalid|Rejected|In Progress)[[:space:]]*$/\1/p' <<<"$output" | tail -n 1)"
  echo "notary: archive=$(notary_label "$archive") id=${id:-none} status=${status:-none}" >&"$STATUS_FD"
  if [[ "$rc" != 0 ]]; then
    echo "notarytool failed or exceeded the ${process_timeout_seconds}s whole-process timeout: $(basename "$archive")" >&2
    return 1
  fi
}

mktemp_zip_path() {
  local prefix="$1"
  local path
  path="$(mktemp "${TMPDIR:-/tmp}/${prefix}.XXXXXX")"
  rm -f "$path"
  printf '%s.zip' "$path"
}

rebuild_dmg_from_app() {
  local app_bundle="$1"
  local dmg_path="$2"
  local sign_identity="${OTTTO_MACOS_CODESIGN_IDENTITY:-}"

  require_command ditto
  require_command hdiutil
  if [[ -z "$sign_identity" ]]; then
    echo "OTTTO_MACOS_CODESIGN_IDENTITY is required to rebuild signed app DMGs." >&2
    exit 2
  fi

  local staging
  staging="$(mktemp -d)"
  ditto "$app_bundle" "$staging/$(basename "$app_bundle")"
  ln -s /Applications "$staging/Applications"
  rm -f "$dmg_path"
  # -mode: the volume root takes the private staging folder's 0700 otherwise.
  hdiutil create -volname "Ottto" -srcfolder "$staging" -mode 0755 -ov -format UDZO "$dmg_path" >/dev/null
  rm -rf "$staging"
  local sign_rc=0
  codesign --force --timestamp --sign "$sign_identity" "$dmg_path" || sign_rc=$?
  if [[ "$sign_rc" -ne 0 ]]; then
    ottto_release_status sign-rebuilt-disk-image fail
    return "$sign_rc"
  fi
  ottto_release_status sign-rebuilt-disk-image pass
}

# Staple the notarization ticket onto the nested Sparkle helper bundles.
#
# Sparkle copies its Updater.app out to ~/Library/Caches/<app>/org.sparkle-project.Sparkle/
# Launcher/<rand>/Updater.app and launchd spawns it (and the Installer/Downloader XPC
# services) as standalone processes. Stapling only the OUTER app leaves those nested
# bundles without their own ticket, so the copied-out Updater.app depends on an ONLINE
# Gatekeeper notarization check. On the build machine that check passes; on a clean,
# offline, or firewalled customer Mac it fails and macOS kills the helper with
# "Gatekeeper policy (Malware) blocked execution" -> "Installer never started archive
# extraction" -> "An error occurred while starting the installer", breaking in-app
# updates. Stapling each nested bundle embeds the ticket so the copies pass Gatekeeper
# OFFLINE. The nested bundles were already notarized recursively when the app was
# submitted, so their tickets exist; stapling them does not invalidate the outer app
# signature (stapler stores the ticket outside the sealed resource envelope).
staple_nested_sparkle() {
  local app_bundle="$1"
  local sparkle_versions="$app_bundle/Contents/Frameworks/Sparkle.framework/Versions/B"
  if [[ ! -d "$sparkle_versions" ]]; then
    return 0
  fi
  local nested label
  for nested in \
    "$sparkle_versions/Updater.app" \
    "$sparkle_versions/XPCServices/Installer.xpc" \
    "$sparkle_versions/XPCServices/Downloader.xpc"; do
    if [[ -e "$nested" ]]; then
      case "$nested" in
        */Updater.app) label="sparkle-updater" ;;
        */Installer.xpc) label="sparkle-installer" ;;
        *) label="sparkle-downloader" ;;
      esac
      stapler_retry staple "$nested" "$label"
      stapler_retry validate "$nested" "$label"
    fi
  done
}

matches_filter() {
  local name="$1"
  local kind="$2"

  if [[ "${#ARTIFACT_NAMES[@]}" -eq 0 && "${#ARTIFACT_KINDS[@]}" -eq 0 ]]; then
    return 0
  fi

  local candidate
  local i
  for ((i = 0; i < ${#ARTIFACT_NAMES[@]}; i++)); do
    candidate="${ARTIFACT_NAMES[$i]}"
    if [[ "$name" == "$candidate" ]]; then
      return 0
    fi
  done

  for ((i = 0; i < ${#ARTIFACT_KINDS[@]}; i++)); do
    candidate="${ARTIFACT_KINDS[$i]}"
    if [[ "$kind" == "$candidate" ]]; then
      return 0
    fi
  done

  return 1
}

# Artifact paths are filenames beside the input manifest; resolve them there,
# never against the working directory or the temporary copy below.
manifest_dir="$(macos_release_manifest_dir "$MANIFEST")"
tmp_manifest="$(mktemp)"
trap 'notary_report_exit; rm -f "$tmp_manifest"; notary_finish_exit' EXIT
cp "$MANIFEST" "$tmp_manifest"

# The artifact list is read before the loop: a jq that fails inside a process
# substitution would end the loop early and leave the rest unprocessed.
artifact_total="$(jq '.artifacts | length' "$MANIFEST")"
artifact_lines="$(jq -c '.artifacts[]' "$MANIFEST")"
index=0
processed=0
while IFS= read -r artifact; do
  [[ -n "$artifact" ]] || continue
  NOTARY_PHASE="artifact-inputs"
  platform="$(jq -r '.platform' <<<"$artifact")"
  path_ref="$(jq -r '.path' <<<"$artifact")"
  verification_ref="$(jq -r '.verification_path // empty' <<<"$artifact")"
  kind="$(jq -r '.kind' <<<"$artifact")"
  name="$(jq -r '.name' <<<"$artifact")"

  if [[ "$platform" != "macos" ]]; then
    index=$((index + 1))
    continue
  fi
  if ! matches_filter "$name" "$kind"; then
    index=$((index + 1))
    continue
  fi
  if ! path="$(macos_release_path "$manifest_dir" "$path_ref")"; then
    echo "Artifact path for $name must be a release filename beside the manifest" >&2
    exit 1
  fi
  if [[ ! -f "$path" ]]; then
    echo "Artifact archive does not exist for $name: $path_ref" >&2
    exit 1
  fi
  if ! verification_path="$(macos_release_path "$manifest_dir" "$verification_ref")"; then
    echo "Verification path for $name must be a release filename beside the manifest" >&2
    exit 1
  fi
  if [[ ! -e "$verification_path" ]]; then
    echo "Verification path does not exist for $name: $verification_ref" >&2
    exit 1
  fi

  # Each check below reports one status line (scripts/macos_release_status.sh)
  # with a fixed label for the artifact's kind as its detail; the manifest's
  # own values, names and paths stay out of it.
  kind_label="$(ottto_release_artifact_label "$kind")"
  NOTARY_PHASE="signature"
  if ! codesign --verify --strict --verbose=2 "$verification_path" >/dev/null 2>&1; then
    echo "Code signature does not verify for $name" >&2
    ottto_release_status signature-verifies fail "" "$kind_label"
    exit 1
  fi
  ottto_release_status signature-verifies pass "" "$kind_label"
  NOTARY_PHASE="submit-and-staple"
  role=""
  if [[ "$PRIVACY_GATE" == "true" && "$VALIDATE_ONLY" != "true" ]] && ! role="$(notary_role "$kind" "$path")"; then
    echo "Artifact $name is not one of the release privacy gate's fixed archives" >&2
    exit 1
  fi

  if [[ "$kind" == "macos_app" ]]; then
    if [[ "$VALIDATE_ONLY" != "true" ]]; then
      # The app ZIP carries no resource forks or extended attributes.
      if [[ "$PRIVACY_GATE" == "true" ]]; then
        app_zip_dir="$(mktemp -d "$OTTTO_PRIVACY_WORK/app-zip.XXXXXX")"
        ditto -c -k --keepParent --norsrc --noextattr "$verification_path" "$app_zip_dir/ottto-app-notary.zip"
        privacy_seal app_notary_zip "$app_zip_dir" --expect-app "$verification_path"
        notary_submit "$PRIVACY_SEALED"
        rm -rf "$app_zip_dir"
      else
        app_notary_zip="$(mktemp_zip_path ottto-app-notary)"
        ditto -c -k --keepParent --norsrc --noextattr "$verification_path" "$app_notary_zip"
        notary_submit "$app_notary_zip"
        rm -f "$app_notary_zip"
      fi
      prepare_app_staple_target "$verification_path"
      stapler_retry staple "$verification_path" app-before-rebuild
      stapler_retry validate "$verification_path" app-before-rebuild
      # Staple the nested Sparkle helper bundles before rebuilding the DMG so the
      # shipped DMG carries an app whose copied-out updater passes Gatekeeper offline.
      staple_nested_sparkle "$verification_path"
      # Signing and stapling created the seals and staple tickets under the
      # build umask; set the shipped modes again (modes are not sealed).
      ottto_release_normalize_modes "$verification_path"
      rebuild_dmg_from_app "$verification_path" "$path"
      if [[ "$PRIVACY_GATE" == "true" ]]; then
        privacy_seal "$role" "$manifest_dir"
        notary_submit "$PRIVACY_SEALED"
      else
        notary_submit "$path"
      fi
    fi
    stapler_retry staple "$path" disk-image
    stapler_retry validate "$path" disk-image
    stapler_retry staple "$verification_path" app-final
    stapler_retry validate "$verification_path" app-final
  elif [[ "$VALIDATE_ONLY" != "true" ]]; then
    if [[ "$PRIVACY_GATE" == "true" ]]; then
      privacy_seal "$role" "$manifest_dir"
      notary_submit "$PRIVACY_SEALED"
    else
      notary_submit "$path"
    fi
  fi

  NOTARY_PHASE="assessment"
  if ! spctl --assess --type "$(gatekeeper_assessment_type "$kind")" --verbose "$verification_path" >/dev/null 2>&1; then
    echo "Gatekeeper assessment failed for $name" >&2
    ottto_release_status gatekeeper-assessment fail "" "$kind_label"
    exit 1
  fi
  ottto_release_status gatekeeper-assessment pass "" "$kind_label"
  # The checks macOS runs before it launches the stapled app, including the
  # embedded provisioning profile. A profile it rejects would stop every
  # updated copy from launching, so this runs before the manifest says notarized.
  if [[ "$kind" == "macos_app" ]]; then
    if ! command -v syspolicy_check >/dev/null 2>&1; then
      ottto_release_status syspolicy-distribution skipped tool-missing
    elif ! syspolicy_check distribution "$verification_path" >/dev/null 2>&1; then
      echo "syspolicy_check distribution refused $name" >&2
      ottto_release_status syspolicy-distribution fail
      exit 1
    else
      ottto_release_status syspolicy-distribution pass
    fi
  fi
  NOTARY_PHASE="manifest"
  sha256="$(sha256_file "$path")"
  jq \
    --argjson index "$index" \
    --arg sha256 "$sha256" \
    '.artifacts[$index].notarized = true
      | .artifacts[$index].gatekeeper_assessed = true
      | .artifacts[$index].sha256 = $sha256' \
    "$tmp_manifest" > "$tmp_manifest.next"
  mv "$tmp_manifest.next" "$tmp_manifest"

  processed=$((processed + 1))
  index=$((index + 1))
done <<<"$artifact_lines"

NOTARY_PHASE="manifest"
if [[ "$index" -ne "$artifact_total" ]]; then
  echo "Notarization read $index of $artifact_total manifest artifacts" >&2
  ottto_release_status artifacts-read fail
  exit 1
fi
if [[ "$processed" -eq 0 ]]; then
  echo "No macOS artifacts matched the notarization filter." >&2
  exit 1
fi

mv "$tmp_manifest" "$MANIFEST"
trap 'notary_report_exit; notary_finish_exit' EXIT
echo "Updated notarization state in $MANIFEST"
NOTARY_DONE=true

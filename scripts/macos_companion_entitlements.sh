#!/usr/bin/env bash

# The Companion app executable is the only code signed with an entitlement
# plist. The plist lives in the private app's Swift package, so the dev
# build and this release packager sign the same permission surface. The
# ad-hoc plist may grant exactly one thing: sending Apple Events, which the
# "Terminal folder" action uses to read the front terminal tab's folder, and
# Claude Code sign-in uses to open Terminal, after the person allows
# Automation. No App Sandbox, no Accessibility, and never on
# the bundled ottto CLI, ottto-service or Sparkle helpers.
OTTTO_MACOS_COMPANION_ENTITLEMENT_KEY="com.apple.security.automation.apple-events"
# shellcheck disable=SC2034 # read by the sourcing packager and its tests
OTTTO_MACOS_APPLE_EVENTS_USAGE="Ottto reads the folder in your selected terminal tab when you choose Terminal folder, and opens Terminal when you sign in to Claude Code."

# Developer ID signed builds use the release plist instead: Apple Events plus
# an exclusive data protection keychain group for the Companion's Secure
# Enclave keys. That group is a restricted entitlement, so macOS launches the
# app only when Contents/embedded.provisionprofile (a Developer ID profile for
# this App ID that lists the signing certificate) authorizes it. Ad-hoc dev and
# preview builds keep the Apple Events-only plist and never carry a profile.
# Both files come from the private app source at the pinned commit, relative
# to the app's Swift package root.
OTTTO_MACOS_TEAM_ID="YRNP9UD7WY"
OTTTO_MACOS_COMPANION_APP_ID="$OTTTO_MACOS_TEAM_ID.net.ottto.Companion"
OTTTO_MACOS_COMPANION_KEYCHAIN_GROUP="$OTTTO_MACOS_COMPANION_APP_ID.cloud"
# shellcheck disable=SC2034 # read by the sourcing packager and its tests
OTTTO_MACOS_COMPANION_RELEASE_ENTITLEMENTS_FILE="Companion.release.entitlements.plist"
# shellcheck disable=SC2034 # read by the sourcing packager and its tests
OTTTO_MACOS_COMPANION_PROFILE_FILE="Signing/OtttoCompanion_DeveloperID.provisionprofile"
OTTTO_MACOS_COMPANION_PROFILE_CHECK="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/macos_companion_profile.py"
# shellcheck source=scripts/macos_release_status.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/macos_release_status.sh"

ottto_macos_check_companion_entitlements() {
  local plist="${1:-}"
  local json
  if [[ -z "$plist" || ! -f "$plist" || -L "$plist" ]]; then
    echo "Companion entitlements plist is missing: $plist" >&2
    return 1
  fi
  if ! plutil -lint -s "$plist" >/dev/null 2>&1; then
    echo "Companion entitlements plist is not a valid property list: $plist" >&2
    return 1
  fi
  if ! json="$(plutil -convert json -o - -- "$plist" 2>/dev/null)"; then
    echo "Companion entitlements plist could not be read: $plist" >&2
    return 1
  fi
  if ! jq -e --arg key "$OTTTO_MACOS_COMPANION_ENTITLEMENT_KEY" \
    'type == "object" and keys == [$key] and .[$key] == true' <<<"$json" >/dev/null; then
    echo "Companion entitlements must grant only $OTTTO_MACOS_COMPANION_ENTITLEMENT_KEY = true" >&2
    return 1
  fi
}

# Prints the signed entitlement keys of a code path as a sorted JSON array.
ottto_macos_signed_entitlement_keys() {
  local code="${1:-}"
  local xml
  # A codesign failure is an error, never "no entitlements".
  if ! xml="$(codesign -d --entitlements - --xml "$code" 2>/dev/null)"; then
    echo "Could not read the code signature of $code" >&2
    return 1
  fi
  if [[ -z "$xml" ]]; then
    printf '[]\n'
    return 0
  fi
  plutil -convert json -o - - <<<"$xml" | jq -c 'keys'
}

# Prints the full signed entitlements of a code path as sorted compact JSON
# ({} when it has none).
ottto_macos_signed_entitlements_json() {
  local code="${1:-}"
  local xml
  if ! xml="$(codesign -d --entitlements - --xml "$code" 2>/dev/null)"; then
    echo "Could not read the code signature of $code" >&2
    return 1
  fi
  if [[ -z "$xml" ]]; then
    printf '{}\n'
    return 0
  fi
  plutil -convert json -o - - <<<"$xml" | jq -cS .
}

# The exact release entitlement set, as sorted compact JSON.
ottto_macos_companion_release_entitlements_json() {
  jq -cnS \
    --arg apple_events "$OTTTO_MACOS_COMPANION_ENTITLEMENT_KEY" \
    --arg app_id "$OTTTO_MACOS_COMPANION_APP_ID" \
    --arg team "$OTTTO_MACOS_TEAM_ID" \
    --arg group "$OTTTO_MACOS_COMPANION_KEYCHAIN_GROUP" \
    '{($apple_events): true,
      "com.apple.application-identifier": $app_id,
      "com.apple.developer.team-identifier": $team,
      "keychain-access-groups": [$group]}'
}

ottto_macos_check_companion_release_entitlements() {
  local plist="${1:-}"
  local json
  if [[ -z "$plist" || ! -f "$plist" || -L "$plist" ]]; then
    echo "Companion release entitlements plist is missing: $plist" >&2
    return 1
  fi
  if ! plutil -lint -s "$plist" >/dev/null 2>&1 ||
    ! json="$(plutil -convert json -o - -- "$plist" 2>/dev/null | jq -cS .)"; then
    echo "Companion release entitlements plist is not a valid property list: $plist" >&2
    return 1
  fi
  if [[ "$json" != "$(ottto_macos_companion_release_entitlements_json)" ]]; then
    echo "Companion release entitlements must be exactly Apple Events, the Companion App ID, its team and the $OTTTO_MACOS_COMPANION_KEYCHAIN_GROUP keychain group" >&2
    return 1
  fi
}

# ottto_macos_check_companion_profile <profile> [<signing leaf sha256>]
# Authenticates the Apple provisioning CMS and checks that it authorizes the
# release entitlements: App ID, team, all devices, the keychain group, more
# than a year left and, when given, the signing certificate. A second argument
# that is not 64 lowercase hex digits (an empty one too) fails the check.
# On failure OTTTO_MACOS_PROFILE_REASON holds fixed reason codes for the
# caller's status line (the profile checker's codes, joined by "+").
OTTTO_MACOS_PROFILE_REASON=""
ottto_macos_check_companion_profile() {
  local profile="${1:-}"
  local leaf="${2:-}"
  local work codes rc=0
  local -a leaf_args=()
  OTTTO_MACOS_PROFILE_REASON=""
  if [[ -z "$profile" || ! -f "$profile" || -L "$profile" || ! -s "$profile" ]]; then
    echo "Companion provisioning profile is missing" >&2
    OTTTO_MACOS_PROFILE_REASON="profile-missing"
    return 1
  fi
  if [[ $# -ge 2 && ! "$leaf" =~ ^[0-9a-f]{64}$ ]]; then
    echo "The signing certificate's SHA-256 is missing or malformed; the profile cannot be matched to it" >&2
    OTTTO_MACOS_PROFILE_REASON="certificate-hash-malformed"
    return 1
  fi
  work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/ottto-profile.XXXXXX")" || return 1
  if ! python3 -I "$OTTTO_MACOS_COMPANION_PROFILE_CHECK" --verify-cms <"$profile" >"$work/profile.plist" 2>/dev/null ||
    [[ ! -s "$work/profile.plist" ]]; then
    echo "Companion provisioning profile: Apple CMS signature verification failed" >&2
    OTTTO_MACOS_PROFILE_REASON="cms-verification"
    rm -rf "$work"
    return 1
  fi
  if [[ $# -ge 2 ]]; then
    leaf_args=(--leaf-sha256 "$leaf")
  fi
  # The checker prints its reason codes on standard output; messages stay on
  # standard error.
  codes="$(python3 -I "$OTTTO_MACOS_COMPANION_PROFILE_CHECK" --decoded "$work/profile.plist" \
    --team "$OTTTO_MACOS_TEAM_ID" --app-id "$OTTTO_MACOS_COMPANION_APP_ID" \
    --keychain-group "$OTTTO_MACOS_COMPANION_KEYCHAIN_GROUP" "${leaf_args[@]+"${leaf_args[@]}"}")" || rc=1
  if [[ "$rc" -ne 0 ]]; then
    codes="${codes%%$'\n'*}"
    OTTTO_MACOS_PROFILE_REASON="${codes:-profile-check-error}"
  fi
  rm -rf "$work"
  return "$rc"
}

# SHA-256 of the leaf certificate (DER) that signed a code path: prints 64
# lowercase hex digits and returns 0, or prints nothing and returns 1 (no
# certificate, a failed hash or output that is not a SHA-256).
ottto_macos_signing_leaf_sha256() {
  local code="${1:-}"
  local work digest="" rc=1
  work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/ottto-leaf.XXXXXX")" || return 1
  if codesign -d --extract-certificates="$work/cert" "$code" >/dev/null 2>&1 && [[ -s "$work/cert0" ]] &&
    digest="$(shasum -a 256 "$work/cert0" 2>/dev/null)"; then
    digest="${digest%% *}"
    if [[ "$digest" =~ ^[0-9a-f]{64}$ ]]; then
      printf '%s\n' "$digest"
      rc=0
    fi
  fi
  rm -rf "$work"
  return "$rc"
}

# ottto_macos_check_signed_companion_release <Ottto.app> [<committed profile copy>]
# A Developer ID signed app: exactly the release entitlements, an embedded
# profile (the committed bytes, when given) that authorizes them and lists the
# certificate that actually signed the app, and no entitlements on helpers.
# Each of the five checks reports its own status line and the first failure
# stops the rest, so the last line names the check that failed.
ottto_macos_check_signed_companion_release() {
  local app="${1:-}"
  local source_profile="${2:-}"
  local embedded="$app/Contents/embedded.provisionprofile"
  local actual leaf helper
  if ! actual="$(ottto_macos_signed_entitlements_json "$app")"; then
    ottto_release_status signed-entitlements fail signature-unreadable
    return 1
  fi
  if [[ "$actual" != "$(ottto_macos_companion_release_entitlements_json)" ]]; then
    echo "Signed Ottto.app must carry exactly the Companion release entitlements" >&2
    ottto_release_status signed-entitlements fail not-release-entitlements
    return 1
  fi
  ottto_release_status signed-entitlements pass
  if [[ ! -f "$embedded" || -L "$embedded" ]]; then
    echo "Signed Ottto.app has no embedded provisioning profile; it would not launch" >&2
    ottto_release_status embedded-profile fail profile-missing
    return 1
  fi
  if [[ -n "$source_profile" ]] && ! cmp -s "$source_profile" "$embedded"; then
    echo "The embedded provisioning profile is not the committed Companion profile" >&2
    ottto_release_status embedded-profile fail not-committed-profile
    return 1
  fi
  ottto_release_status embedded-profile pass
  if ! leaf="$(ottto_macos_signing_leaf_sha256 "$app")" || [[ ! "$leaf" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Could not read the SHA-256 of the certificate that signed Ottto.app" >&2
    ottto_release_status signing-certificate fail certificate-unreadable
    return 1
  fi
  ottto_release_status signing-certificate pass
  if ! ottto_macos_check_companion_profile "$embedded" "$leaf"; then
    ottto_release_status profile-authorizes-signing fail "$OTTTO_MACOS_PROFILE_REASON"
    return 1
  fi
  ottto_release_status profile-authorizes-signing pass
  for helper in "$app/Contents/Helpers/ottto" "$app/Contents/Helpers/ottto-service"; do
    if [[ "$(ottto_macos_signed_entitlement_keys "$helper")" != "[]" ]]; then
      echo "Bundled helpers must not carry entitlements: ${helper#"$app"/}" >&2
      ottto_release_status helper-entitlements fail
      return 1
    fi
  done
  ottto_release_status helper-entitlements pass
}

#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PACKAGE_SCRIPT="$ROOT/scripts/macos_package.sh"
# shellcheck source=scripts/macos_companion_entitlements.sh
source "$ROOT/scripts/macos_companion_entitlements.sh"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "$*" >&2
  exit 1
}

write_plist() {
  local path="$1"
  local body="$2"
  cat >"$path" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
$body
</dict>
</plist>
PLIST
}

valid="$TMP_DIR/valid.plist"
write_plist "$valid" "  <key>com.apple.security.automation.apple-events</key>
  <true/>"
ottto_macos_check_companion_entitlements "$valid" || fail "the Apple Events entitlement alone must be accepted"

reject() {
  local name="$1"
  local path="$2"
  if ottto_macos_check_companion_entitlements "$path" 2>/dev/null; then
    fail "Companion entitlements must reject $name"
  fi
}
write_plist "$TMP_DIR/sandbox.plist" "  <key>com.apple.security.automation.apple-events</key>
  <true/>
  <key>com.apple.security.app-sandbox</key>
  <true/>"
reject "an extra App Sandbox key" "$TMP_DIR/sandbox.plist"
write_plist "$TMP_DIR/false.plist" "  <key>com.apple.security.automation.apple-events</key>
  <false/>"
reject "a false value" "$TMP_DIR/false.plist"
write_plist "$TMP_DIR/other.plist" "  <key>com.apple.security.cs.disable-library-validation</key>
  <true/>"
reject "another entitlement" "$TMP_DIR/other.plist"
write_plist "$TMP_DIR/empty.plist" ""
reject "an empty plist" "$TMP_DIR/empty.plist"
printf 'not a plist' >"$TMP_DIR/garbage.plist"
reject "a malformed file" "$TMP_DIR/garbage.plist"
reject "a missing file" "$TMP_DIR/missing.plist"
ln -s "$valid" "$TMP_DIR/link.plist"
reject "a symlink" "$TMP_DIR/link.plist"

# Release plist: exactly Apple Events, the App ID, the team and the keychain group.
release="$TMP_DIR/release.plist"
release_body="  <key>com.apple.security.automation.apple-events</key>
  <true/>
  <key>com.apple.application-identifier</key>
  <string>YRNP9UD7WY.net.ottto.Companion</string>
  <key>com.apple.developer.team-identifier</key>
  <string>YRNP9UD7WY</string>
  <key>keychain-access-groups</key>
  <array>
    <string>YRNP9UD7WY.net.ottto.Companion.cloud</string>
  </array>"
write_plist "$release" "$release_body"
ottto_macos_check_companion_release_entitlements "$release" || fail "the release entitlement set must be accepted"
reject "the release set as the ad-hoc plist" "$release"
reject_release() {
  local name="$1"
  local path="$2"
  if ottto_macos_check_companion_release_entitlements "$path" 2>/dev/null; then
    fail "Companion release entitlements must reject $name"
  fi
}
reject_release "the ad-hoc set" "$valid"
write_plist "$TMP_DIR/release-extra.plist" "$release_body
  <key>com.apple.security.get-task-allow</key>
  <true/>"
reject_release "an extra key" "$TMP_DIR/release-extra.plist"
write_plist "$TMP_DIR/release-app-id.plist" "${release_body/<string>YRNP9UD7WY.net.ottto.Companion</<string>YRNP9UD7WY.net.ottto.Other<}"
reject_release "another App ID" "$TMP_DIR/release-app-id.plist"
write_plist "$TMP_DIR/release-group.plist" "${release_body/Companion.cloud/Companion.other}"
reject_release "another keychain group" "$TMP_DIR/release-group.plist"
write_plist "$TMP_DIR/release-wide-group.plist" "${release_body/Companion.cloud/*}"
reject_release "a wildcard keychain group" "$TMP_DIR/release-wide-group.plist"
write_plist "$TMP_DIR/release-two-groups.plist" "$release_body
  <key>keychain-access-groups-extra</key>
  <string>YRNP9UD7WY.other</string>"
reject_release "a second keychain key" "$TMP_DIR/release-two-groups.plist"
write_plist "$TMP_DIR/release-false.plist" "${release_body/<true\/>/<false/>}"
reject_release "Apple Events set to false" "$TMP_DIR/release-false.plist"
reject_release "a missing file" "$TMP_DIR/missing.plist"
ln -s "$release" "$TMP_DIR/release-link.plist"
reject_release "a symlink" "$TMP_DIR/release-link.plist"
[[ "$(plutil -convert json -o - -- "$release" | jq -cS .)" == "$(ottto_macos_companion_release_entitlements_json)" ]] ||
  fail "the release entitlement constant must match the release plist"

# Profile checks on a synthetic decoded profile (what `security cms -D` prints);
# no real certificate is needed. write_profile <file> <python statements>.
LEAF_BYTES="synthetic-leaf-certificate"
LEAF_SHA="$(printf '%s' "$LEAF_BYTES" | shasum -a 256 | awk '{print $1}')"
PROFILE_NOW="2026-12-01T00:00:00Z"
write_profile() {
  python3 -I - "$1" "$LEAF_BYTES" "$2" <<'PYTHON'
import datetime, plistlib, sys
path, leaf, edits = sys.argv[1], sys.argv[2].encode(), sys.argv[3]
now = datetime.datetime(2026, 12, 1)
profile = {
    "AppIDName": "Synthetic",
    "ApplicationIdentifierPrefix": ["YRNP9UD7WY"],
    "CreationDate": now,
    "DeveloperCertificates": [b"other-certificate", leaf],
    "Entitlements": {
        "com.apple.application-identifier": "YRNP9UD7WY.net.ottto.Companion",
        "com.apple.developer.team-identifier": "YRNP9UD7WY",
        "keychain-access-groups": ["YRNP9UD7WY.*"],
    },
    "ExpirationDate": now + datetime.timedelta(days=6570),
    "Name": "Synthetic Team Profile Name",
    "Platform": ["OSX"],
    "ProvisionsAllDevices": True,
    "TeamIdentifier": ["YRNP9UD7WY"],
    "TeamName": "Synthetic Team Name",
    "UUID": "00000000-0000-0000-0000-000000000000",
    "Version": 1,
}
exec(edits)
with open(path, "wb") as handle:
    plistlib.dump(profile, handle)
PYTHON
}
profile_check() {
  python3 -I "$ROOT/scripts/macos_companion_profile.py" --decoded "$1" --team YRNP9UD7WY \
    --app-id YRNP9UD7WY.net.ottto.Companion --keychain-group YRNP9UD7WY.net.ottto.Companion.cloud \
    --now "$PROFILE_NOW" "${@:2}"
}
write_profile "$TMP_DIR/profile.plist" "pass"
profile_check "$TMP_DIR/profile.plist" --leaf-sha256 "$LEAF_SHA" || fail "a good Developer ID profile must pass"
profile_check "$TMP_DIR/profile.plist" || fail "a good profile must pass before the signing leaf is known"
write_profile "$TMP_DIR/profile-exact-group.plist" \
  'profile["Entitlements"]["keychain-access-groups"] = ["YRNP9UD7WY.net.ottto.Companion.cloud"]'
profile_check "$TMP_DIR/profile-exact-group.plist" --leaf-sha256 "$LEAF_SHA" ||
  fail "an exact keychain group entry must authorize the group"
reject_profile() {
  local name="$1"
  local expected="$2"
  local edits="$3"
  write_profile "$TMP_DIR/bad-profile.plist" "$edits"
  if profile_check "$TMP_DIR/bad-profile.plist" --leaf-sha256 "$LEAF_SHA" 2>"$TMP_DIR/bad-profile.err"; then
    fail "the profile check must reject $name"
  fi
  grep -Fq "$expected" "$TMP_DIR/bad-profile.err" ||
    fail "the profile check did not explain $name: $(cat "$TMP_DIR/bad-profile.err")"
  # Fixed lines only: no names, UUIDs, certificates or fingerprints.
  if grep -Eq "Synthetic|00000000-0000|$LEAF_SHA|$LEAF_BYTES" "$TMP_DIR/bad-profile.err"; then
    fail "the profile check printed profile details for $name"
  fi
}
reject_profile "another team" "TeamIdentifier" 'profile["TeamIdentifier"] = ["ZZZZZZZZZZ"]'
reject_profile "another App ID" "application identifier" \
  'profile["Entitlements"]["com.apple.application-identifier"] = "YRNP9UD7WY.net.ottto.Other"'
reject_profile "a wildcard App ID" "application identifier" \
  'profile["Entitlements"]["com.apple.application-identifier"] = "YRNP9UD7WY.*"'
reject_profile "another entitlement team" "team identifier" \
  'profile["Entitlements"]["com.apple.developer.team-identifier"] = "ZZZZZZZZZZ"'
reject_profile "a development profile" "ProvisionsAllDevices" \
  'del profile["ProvisionsAllDevices"]; profile["ProvisionedDevices"] = ["device"]'
reject_profile "an uncovered keychain group" "keychain access group" \
  'profile["Entitlements"]["keychain-access-groups"] = ["YRNP9UD7WY.net.ottto.Other"]'
reject_profile "no keychain groups" "keychain access group" 'del profile["Entitlements"]["keychain-access-groups"]'
reject_profile "an iOS profile" "not a macOS profile" 'profile["Platform"] = ["iOS"]'
reject_profile "an expiry within a year" "expires within 365 days" \
  'profile["ExpirationDate"] = now + datetime.timedelta(days=300)'
reject_profile "a profile without the signing certificate" "signing certificate is not listed" \
  'profile["DeveloperCertificates"] = [b"other-certificate"]'
reject_profile "no certificates" "no developer certificates" 'profile["DeveloperCertificates"] = []'
printf 'not a plist' >"$TMP_DIR/garbage-profile.plist"
if profile_check "$TMP_DIR/garbage-profile.plist" 2>/dev/null; then
  fail "the profile check must reject an undecodable profile"
fi
# [behaviour] A failed check prints its fixed reason codes on standard output,
# joined by "+", for the release status line; a good profile prints nothing.
write_profile "$TMP_DIR/two-faults.plist" \
  'profile["TeamIdentifier"] = ["ZZZZZZZZZZ"]; profile["DeveloperCertificates"] = [b"other-certificate"]'
[[ "$(profile_check "$TMP_DIR/two-faults.plist" --leaf-sha256 "$LEAF_SHA" 2>/dev/null || true)" == "team+certificate-not-listed" ]] ||
  fail "the profile check must print its reason codes"
[[ "$(profile_check "$TMP_DIR/garbage-profile.plist" 2>/dev/null || true)" == "not-a-property-list" ]] ||
  fail "the profile check must print a reason code for an undecodable profile"
[[ -z "$(profile_check "$TMP_DIR/profile.plist" --leaf-sha256 "$LEAF_SHA")" ]] ||
  fail "a good profile must print no reason code"

# [behaviour] Status lines hold fixed tokens only: a value that is not a plain
# token is replaced, never printed, and the line goes to OTTTO_STATUS_FD.
[[ "$(ottto_release_status signed-entitlements pass 2>&1)" == "check: name=signed-entitlements result=pass" ]] ||
  fail "a status line must name the check and its result"
[[ "$(OTTTO_STATUS_FD=9 ottto_release_status packaged-app-launch fail crash_report exit-137 9>&1 2>/dev/null)" == \
  "check: name=packaged-app-launch result=fail reason=crash_report detail=exit-137" ]] ||
  fail "a status line must go to OTTTO_STATUS_FD with its reason and detail"
[[ "$(ottto_release_status "A Name" pass "/private/path" "host name" 2>&1)" == \
  "check: name=unnamed-check result=pass reason=unprintable detail=unprintable" ]] ||
  fail "a status line must never print a value that is not a plain token"
[[ "$(ottto_release_status some-check maybe 2>&1)" == "check: name=some-check result=fail reason=invalid-result" ]] ||
  fail "a status line must reject an unknown result"
[[ "$(OTTTO_STATUS_FD=7 ottto_release_status some-check pass 2>&1 7>&-)" == "check: name=some-check result=pass" ]] ||
  fail "a closed status descriptor must fall back to standard error"
# Reporting is best effort: with nowhere to write, the call still succeeds, so
# a failed write can never turn a passed check into a failed one.
(ottto_release_status some-check pass) 2>&- ||
  fail "a status line that cannot be written must not fail its caller"
[[ "$(ottto_release_artifact_label macos_app) $(ottto_release_artifact_label cli) $(ottto_release_artifact_label daemon)" == "macos_app cli daemon" &&
  "$(ottto_release_artifact_label release-host-01)" == "other" && "$(ottto_release_artifact_label)" == "other" ]] ||
  fail "a status line's artifact label must be one of the fixed labels"
(ottto_release_option_value --name value) || fail "an option with a value must be accepted"
if (ottto_release_option_value --name) 2>/dev/null || (ottto_release_option_value --name "") 2>/dev/null; then
  fail "an option without a value must be refused"
fi
# bash 3.2 ends a script with status 0 after an expansion error (an unset
# variable, say) once an EXIT trap is set. Each release tool's trap must fail
# such a run and close it with its own status line. The probe copies the
# tools and adds one unset variable before argument parsing.
probe_dir="$TMP_DIR/unset-probe"
mkdir "$probe_dir"
cp "$ROOT"/scripts/macos_*.sh "$probe_dir/"
for probe in \
  "macos_package.sh check: name=package-phase result=fail reason=arguments" \
  "macos_notarize.sh check: name=notary-phase result=fail reason=setup" \
  "macos_release_gate.sh check: name=release-gate result=fail reason=stopped-early"; do
  tool="${probe%% *}"
  closing="${probe#* }"
  awk '!injected && $0 == "while [[ $# -gt 0 ]]; do" { print "echo \"$__unset_status_probe__\""; injected = 1 } { print }' \
    "$ROOT/scripts/$tool" > "$probe_dir/$tool"
  grep -Fq '__unset_status_probe__' "$probe_dir/$tool" || fail "the unset-variable probe did not find $tool's argument parser"
  for probe_bash in /bin/bash bash; do
    if "$probe_bash" "$probe_dir/$tool" --help >/dev/null 2>"$TMP_DIR/unset-probe.err"; then
      fail "$tool must fail when an expansion error ends it ($probe_bash)"
    fi
    if [[ "$(grep -c '^check: ' "$TMP_DIR/unset-probe.err")" != 1 ]] || ! grep -Fxq "$closing" "$TMP_DIR/unset-probe.err"; then
      fail "$tool must close a run that an expansion error ended with its status line ($probe_bash): $(cat "$TMP_DIR/unset-probe.err")"
    fi
  done
done

# The release wrapper must refuse unauthenticated inputs even when their
# payload is a valid profile. Exercise the native verifier with no fixtures.
expect_authentication_failure() {
  if ottto_macos_check_companion_profile "$1" 2>"$TMP_DIR/verify-profile.err"; then
    fail "the profile wrapper must reject $2"
  fi
  grep -Fq "Apple CMS signature verification failed" "$TMP_DIR/verify-profile.err" ||
    fail "the profile wrapper did not report a verification failure for $2"
}
expect_authentication_failure "$TMP_DIR/profile.plist" "an unsigned profile"
/usr/bin/openssl req -new -x509 -newkey rsa:2048 -nodes -subj /CN=Profile-Fixture \
  -keyout "$TMP_DIR/fixture.key" -out "$TMP_DIR/fixture.pem" >/dev/null 2>&1
/usr/bin/openssl smime -sign -binary -nodetach -in "$TMP_DIR/profile.plist" \
  -signer "$TMP_DIR/fixture.pem" -inkey "$TMP_DIR/fixture.key" -outform DER -out "$TMP_DIR/untrusted.cms"
expect_authentication_failure "$TMP_DIR/untrusted.cms" "a profile from an untrusted signer"
python3 -I - "$TMP_DIR/untrusted.cms" "$TMP_DIR/tampered.cms" <<'PYTHON'
import sys
from pathlib import Path

source, target = map(Path, sys.argv[1:])
data = source.read_bytes()
old = b"<key>TeamIdentifier</key>"
assert data.count(old) == 1
target.write_bytes(data.replace(old, b"<key>TeamIdentifieX</key>"))
PYTHON
expect_authentication_failure "$TMP_DIR/tampered.cms" "a tampered profile"

# Fixtures provide authenticated content and the app's extracted signing leaf.
FAKE_BIN="$TMP_DIR/fake-bin"
mkdir -p "$FAKE_BIN"
REAL_PROFILE_PYTHON="$(command -v python3)"
export REAL_PROFILE_PYTHON
cat >"$FAKE_BIN/python3" <<'PYTHON'
#!/usr/bin/env bash
if [[ "${1:-}" == "-I" && "${2:-}" == */macos_companion_profile.py && "${3:-}" == "--verify-cms" ]]; then
  cat "$FIXTURE_DECODED_PROFILE"
  exit "${FIXTURE_VERIFY_STATUS:-0}"
fi
exec "$REAL_PROFILE_PYTHON" "$@"
PYTHON
cat >"$FAKE_BIN/codesign" <<'CODESIGN'
#!/usr/bin/env bash
# -d --extract-certificates=<prefix> <code> writes the leaf;
# -d --entitlements - --xml <code> prints the fixture entitlements.
for arg in "$@"; do
  case "$arg" in
    --extract-certificates=*) printf '%s' "$FIXTURE_LEAF" >"${arg#*=}0"; exit 0 ;;
  esac
done
target="${*: -1}"
case "$target" in
  */Helpers/*) if [[ -n "${FIXTURE_HELPER_ENTITLEMENTS:-}" ]]; then cat "$FIXTURE_HELPER_ENTITLEMENTS"; fi ;;
  *) cat "$FIXTURE_APP_ENTITLEMENTS" ;;
esac
exit 0
CODESIGN
# shasum: the real one, unless FIXTURE_SHASUM makes it fail, print nothing or
# print something that is not a SHA-256.
REAL_SHASUM="$(command -v shasum)"
cat >"$FAKE_BIN/shasum" <<SHASUM
#!/usr/bin/env bash
case "\${FIXTURE_SHASUM:-}" in
  fail) exit 1 ;;
  empty) exit 0 ;;
  short) printf 'abc123  %s\\n' "\${*: -1}"; exit 0 ;;
esac
exec "$REAL_SHASUM" "\$@"
SHASUM
chmod +x "$FAKE_BIN/python3" "$FAKE_BIN/codesign" "$FAKE_BIN/shasum"
fake_app="$TMP_DIR/Fake.app"
mkdir -p "$fake_app/Contents/Helpers"
printf 'profile bytes' >"$fake_app/Contents/embedded.provisionprofile"
printf 'profile bytes' >"$TMP_DIR/committed.provisionprofile"
signed_check() {
  PATH="$FAKE_BIN:$PATH" FIXTURE_DECODED_PROFILE="${PROFILE_FIXTURE:-$TMP_DIR/profile.plist}" \
    FIXTURE_LEAF="${LEAF_FIXTURE:-$LEAF_BYTES}" FIXTURE_APP_ENTITLEMENTS="${APP_ENTITLEMENTS_FIXTURE:-$release}" \
    FIXTURE_HELPER_ENTITLEMENTS="${HELPER_ENTITLEMENTS_FIXTURE:-}" \
    ottto_macos_check_signed_companion_release "$fake_app" "$@"
}
# The wrappers check expiry against the real clock: give the fixture 18 years from now.
write_profile "$TMP_DIR/profile.plist" \
  'profile["ExpirationDate"] = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) + datetime.timedelta(days=6570)'
signed_check "$TMP_DIR/committed.provisionprofile" 2>"$TMP_DIR/signed-pass.err" ||
  fail "a correctly signed release app must pass"
# [behaviour] The signed app check reports its five checks, in order.
[[ "$(grep '^check: ' "$TMP_DIR/signed-pass.err")" == "check: name=signed-entitlements result=pass
check: name=embedded-profile result=pass
check: name=signing-certificate result=pass
check: name=profile-authorizes-signing result=pass
check: name=helper-entitlements result=pass" ]] || fail "the signed app check must report each of its checks: $(cat "$TMP_DIR/signed-pass.err")"
PATH="$FAKE_BIN:$PATH" FIXTURE_DECODED_PROFILE="$TMP_DIR/profile.plist" \
  ottto_macos_check_companion_profile "$fake_app/Contents/embedded.provisionprofile" ||
  fail "the profile wrapper must accept a good profile"
expect_signed_failure() {
  local name="$1"
  local expected="$2"
  shift 2
  if signed_check "$@" 2>"$TMP_DIR/signed.err"; then
    fail "the signed app check must reject $name"
  fi
  grep -Fq "$expected" "$TMP_DIR/signed.err" ||
    fail "the signed app check did not explain $name: $(cat "$TMP_DIR/signed.err")"
}
# expect_failed_status <line>: the last status line of the failure above. The
# failed check is the last one reported, so it names the failure.
expect_failed_status() {
  [[ "$(grep '^check: ' "$TMP_DIR/signed.err" | tail -n 1)" == "$1" ]] ||
    fail "the signed app check did not end with the status line '$1': $(cat "$TMP_DIR/signed.err")"
}
LEAF_FIXTURE="another-leaf" expect_signed_failure "another signing certificate" "signing certificate is not listed"
expect_failed_status "check: name=profile-authorizes-signing result=fail reason=certificate-not-listed"
# A hash that fails or prints no SHA-256 must not drop the signing-certificate match.
for mode in fail empty short; do
  FIXTURE_SHASUM="$mode" expect_signed_failure "a leaf hash that is $mode" \
    "SHA-256 of the certificate that signed Ottto.app"
  expect_failed_status "check: name=signing-certificate result=fail reason=certificate-unreadable"
  if PATH="$FAKE_BIN:$PATH" FIXTURE_LEAF="$LEAF_BYTES" FIXTURE_SHASUM="$mode" \
    ottto_macos_signing_leaf_sha256 "$fake_app" >"$TMP_DIR/leaf.out" 2>/dev/null; then
    fail "the leaf hash must fail when shasum is $mode"
  fi
  [[ ! -s "$TMP_DIR/leaf.out" ]] || fail "the leaf hash printed output when shasum is $mode"
done
[[ "$(PATH="$FAKE_BIN:$PATH" FIXTURE_LEAF="$LEAF_BYTES" ottto_macos_signing_leaf_sha256 "$fake_app")" == "$LEAF_SHA" ]] ||
  fail "the leaf hash must print the signing certificate's SHA-256"
for bad in "" "abc123" "$(printf '%s' "$LEAF_SHA" | tr a-f A-F)"; do
  if PATH="$FAKE_BIN:$PATH" FIXTURE_DECODED_PROFILE="$TMP_DIR/profile.plist" \
    ottto_macos_check_companion_profile "$fake_app/Contents/embedded.provisionprofile" "$bad" 2>"$TMP_DIR/leaf.err"; then
    fail "the profile wrapper must reject a signing leaf of '$bad'"
  fi
  grep -Fq "missing or malformed" "$TMP_DIR/leaf.err" || fail "the profile wrapper did not explain the leaf '$bad'"
done
APP_ENTITLEMENTS_FIXTURE="$valid" expect_signed_failure "the ad-hoc entitlements" "exactly the Companion release entitlements"
expect_failed_status "check: name=signed-entitlements result=fail reason=not-release-entitlements"
HELPER_ENTITLEMENTS_FIXTURE="$valid" expect_signed_failure "helper entitlements" "Bundled helpers must not carry entitlements"
expect_failed_status "check: name=helper-entitlements result=fail"
printf 'other profile bytes' >"$TMP_DIR/other.provisionprofile"
expect_signed_failure "a different embedded profile" "not the committed Companion profile" "$TMP_DIR/other.provisionprofile"
expect_failed_status "check: name=embedded-profile result=fail reason=not-committed-profile"
PROFILE_FIXTURE="$TMP_DIR/garbage-profile.plist" expect_signed_failure "an undecodable profile" "not a property list"
expect_failed_status "check: name=profile-authorizes-signing result=fail reason=not-a-property-list"
FIXTURE_VERIFY_STATUS=1 expect_signed_failure "a profile that fails Apple's signature check" "Apple CMS signature verification failed"
expect_failed_status "check: name=profile-authorizes-signing result=fail reason=cms-verification"
mv "$fake_app/Contents/embedded.provisionprofile" "$TMP_DIR/moved.provisionprofile"
expect_signed_failure "a missing embedded profile" "no embedded provisioning profile"
expect_failed_status "check: name=embedded-profile result=fail reason=profile-missing"
mv "$TMP_DIR/moved.provisionprofile" "$fake_app/Contents/embedded.provisionprofile"

# Signing: the entitlement lands only where it is passed.
cp /usr/bin/true "$TMP_DIR/companion"
cp /usr/bin/true "$TMP_DIR/helper"
codesign --force --entitlements "$valid" --sign - "$TMP_DIR/companion" >/dev/null 2>&1
codesign --force --sign - "$TMP_DIR/helper" >/dev/null 2>&1
[[ "$(ottto_macos_signed_entitlement_keys "$TMP_DIR/companion")" == "[\"$OTTTO_MACOS_COMPANION_ENTITLEMENT_KEY\"]" ]] ||
  fail "signed Companion entitlements were not read back"
[[ "$(ottto_macos_signed_entitlement_keys "$TMP_DIR/helper")" == "[]" ]] ||
  fail "a helper signed without entitlements must report none"
printf 'not code' >"$TMP_DIR/unsigned"
if ottto_macos_signed_entitlement_keys "$TMP_DIR/unsigned" >/dev/null 2>&1; then
  fail "an unreadable signature must fail, not report no entitlements"
fi

# The packager consumes the shared plist for the Companion only.
# shellcheck disable=SC2016
{
  grep -Fq 'source "$SCRIPT_DIR/macos_companion_entitlements.sh"' "$PACKAGE_SCRIPT" ||
    fail "macOS packaging must source the Companion entitlement policy"
  grep -Fq 'companion_signing_input Companion.entitlements.plist "$COMPANION_ENTITLEMENTS"' "$PACKAGE_SCRIPT" ||
    fail "macOS packaging must read the shared Companion entitlements from the app subtree"
  if ! grep -Fq 'local source="$MAC_APP_SOURCE_PATH/$1"' "$PACKAGE_SCRIPT" ||
    ! grep -Fq '"HEAD:$source"' "$PACKAGE_SCRIPT" ||
    ! grep -Fq 'hash-object -- "$source"' "$PACKAGE_SCRIPT"; then
    fail "macOS packaging must bind the Companion signing inputs to the private source commit"
  fi
  # Signing tools read the committed blob from a neutral folder, not the app checkout path.
  grep -Fq 'mac_app_git cat-file blob "$blob" > "$2"' "$PACKAGE_SCRIPT" ||
    fail "macOS packaging must sign with the committed Companion signing inputs"
  # Developer ID signing: the release plist and the profile, both committed, or no build.
  grep -Fq 'companion_signing_input "$OTTTO_MACOS_COMPANION_RELEASE_ENTITLEMENTS_FILE" "$COMPANION_ENTITLEMENTS"' "$PACKAGE_SCRIPT" ||
    fail "Developer ID signing must use the committed release entitlements"
  grep -Fq 'companion_signing_input "$OTTTO_MACOS_COMPANION_PROFILE_FILE" "$COMPANION_PROFILE"' "$PACKAGE_SCRIPT" ||
    fail "Developer ID signing must use the committed Companion profile"
  grep -Fq 'ottto_macos_check_signed_companion_release "$APP_BUNDLE" "$COMPANION_PROFILE"' "$PACKAGE_SCRIPT" ||
    fail "Developer ID signing must check the signed app against the profile before notarization"
  embed_line="$(grep -Fn 'install -m 0644 "$COMPANION_PROFILE" "$APP_CONTENTS/embedded.provisionprofile"' "$PACKAGE_SCRIPT" | cut -d: -f1)"
  sign_line="$(grep -Fxn 'package_checked sign-companion-executable sign_companion "$APP_MACOS/Ottto"' "$PACKAGE_SCRIPT" | cut -d: -f1)"
  [[ -n "$embed_line" && -n "$sign_line" && "$embed_line" -lt "$sign_line" ]] ||
    fail "the profile must be embedded before the Companion executable is signed"
  grep -Fq 'ottto_macos_check_companion_entitlements "$COMPANION_ENTITLEMENTS"' "$PACKAGE_SCRIPT" ||
    fail "macOS packaging must validate the Companion entitlements before building"
  [[ "$(grep -c -- '--entitlements "$COMPANION_ENTITLEMENTS"' "$PACKAGE_SCRIPT")" -eq 2 ]] ||
    fail "only sign_companion (signed and ad-hoc) may pass the Companion entitlements"
  [[ "$(grep -c -- '--entitlements' "$PACKAGE_SCRIPT")" -eq 2 ]] ||
    fail "no other signing call may pass an entitlements plist"
  # Each signing step runs under its own status name (package_checked).
  for step in 'sign-companion-executable sign_companion "$APP_MACOS/Ottto"' 'sign-app-bundle sign_companion "$APP_BUNDLE"'; do
    grep -Fxq "package_checked $step" "$PACKAGE_SCRIPT" || fail "Companion target must use sign_companion: $step"
  done
  [[ "$(grep -c 'sign_companion "\$' "$PACKAGE_SCRIPT")" -eq 2 ]] || fail "only the Companion executable and the app bundle may use sign_companion"
  for step in 'sign-bundled-cli sign_code "$APP_HELPERS/ottto"' 'sign-bundled-service sign_code "$APP_HELPERS/ottto-service"' \
    'sign-cli sign_code "$OUTPUT_DIR/ottto"' 'sign-service sign_code "$OUTPUT_DIR/ottto-service"'; do
    grep -Fxq "package_checked $step" "$PACKAGE_SCRIPT" || fail "helper must stay on sign_code: $step"
  done
  grep -Fq 'ottto_macos_signed_entitlement_keys "$APP_BUNDLE"' "$PACKAGE_SCRIPT" ||
    fail "macOS packaging must verify the signed app entitlements"
  if ! grep -Fq '<key>NSAppleEventsUsageDescription</key>' "$PACKAGE_SCRIPT" ||
    ! grep -Fq '<string>${OTTTO_MACOS_APPLE_EVENTS_USAGE}</string>' "$PACKAGE_SCRIPT"; then
    fail "the packaged Info.plist must explain Apple Events use"
  fi
}
[[ "$OTTTO_MACOS_APPLE_EVENTS_USAGE" == "Ottto reads the folder in your selected terminal tab when you choose Terminal folder, and opens Terminal when you sign in to Claude Code." ]] ||
  fail "Apple Events usage text changed; update the private dev build to match"

echo "macOS Companion entitlement policy tests passed"

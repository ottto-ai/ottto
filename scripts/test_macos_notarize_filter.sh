#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NOTARIZE="$ROOT/scripts/macos_notarize.sh"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

require_command() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "Required command not found: $1" >&2
    exit 2
  }
}

require_command jq
require_command shasum

FAKE_BIN="$TMP_DIR/bin"
mkdir -p "$FAKE_BIN"

cat > "$FAKE_BIN/xcrun" <<'SH'
#!/usr/bin/env sh
printf 'xcrun %s\n' "$*" >> "$OTTTO_NOTARIZE_TEST_LOG"
if [ -n "${OTTTO_NOTARIZE_TEST_XCRUN_SLEEP:-}" ]; then
  sleep "$OTTTO_NOTARIZE_TEST_XCRUN_SLEEP"
fi
exit 0
SH
chmod +x "$FAKE_BIN/xcrun"

cat > "$FAKE_BIN/codesign" <<'SH'
#!/usr/bin/env sh
printf 'codesign %s\n' "$*" >> "$OTTTO_NOTARIZE_TEST_LOG"
exit 0
SH
chmod +x "$FAKE_BIN/codesign"

cat > "$FAKE_BIN/spctl" <<'SH'
#!/usr/bin/env sh
printf 'spctl %s\n' "$*" >> "$OTTTO_NOTARIZE_TEST_LOG"
exit 0
SH
chmod +x "$FAKE_BIN/spctl"

cat > "$FAKE_BIN/syspolicy_check" <<'SH'
#!/usr/bin/env sh
printf 'syspolicy_check %s\n' "$*" >> "$OTTTO_NOTARIZE_TEST_LOG"
exit "${OTTTO_NOTARIZE_TEST_SYSPOLICY_STATUS:-0}"
SH
chmod +x "$FAKE_BIN/syspolicy_check"

cat > "$FAKE_BIN/ditto" <<'SH'
#!/usr/bin/env sh
printf 'ditto %s\n' "$*" >> "$OTTTO_NOTARIZE_TEST_LOG"
dest=""
for arg in "$@"; do
  dest="$arg"
done
src=""
prev=""
for arg in "$@"; do
  src="$prev"
  prev="$arg"
done
case "$dest" in
  *.zip)
    printf 'fake zip\n' > "$dest"
    ;;
  *)
    if [ -d "$src" ]; then
      cp -R "$src" "$dest"
      # A copy without extended attributes was never launched.
      rm -f "$dest/.test-launched"
    else
      mkdir -p "$dest"
    fi
    ;;
esac
exit 0
SH
chmod +x "$FAKE_BIN/ditto"

cat > "$FAKE_BIN/touch" <<'SH'
#!/usr/bin/env sh
printf 'touch %s\n' "$*" >> "$OTTTO_NOTARIZE_TEST_LOG"
if [ "${OTTTO_NOTARIZE_TEST_TOUCH_PROVENANCE_FAIL:-}" = "1" ]; then
  for arg in "$@"; do
    case "$arg" in
      */Ottto.app/Contents/CodeResources)
        state="${OTTTO_NOTARIZE_TEST_TOUCH_STATE:?touch state required}"
        if [ ! -f "$state" ]; then
          printf 'failed-once\n' > "$state"
          exit 1
        fi
        ;;
    esac
  done
fi
if [ "${OTTTO_NOTARIZE_TEST_TOUCH_LAUNCHED_FAIL:-}" = "1" ]; then
  for arg in "$@"; do
    case "$arg" in
      */Ottto.app/Contents/CodeResources)
        if [ -f "${arg%/Contents/CodeResources}/.test-launched" ]; then
          exit 1
        fi
        ;;
    esac
  done
fi
exec /usr/bin/touch "$@"
SH
chmod +x "$FAKE_BIN/touch"

cat > "$FAKE_BIN/xattr" <<'SH'
#!/usr/bin/env sh
printf 'xattr %s\n' "$*" >> "$OTTTO_NOTARIZE_TEST_LOG"
exit 0
SH
chmod +x "$FAKE_BIN/xattr"

cat > "$FAKE_BIN/hdiutil" <<'SH'
#!/usr/bin/env sh
printf 'hdiutil %s\n' "$*" >> "$OTTTO_NOTARIZE_TEST_LOG"
case "${1:-}" in
  info)
    if [ -n "${OTTTO_NOTARIZE_TEST_HDIUTIL_STATE:-}" ] && [ -f "$OTTTO_NOTARIZE_TEST_HDIUTIL_STATE" ]; then
      cat "$OTTTO_NOTARIZE_TEST_HDIUTIL_STATE"
    fi
    exit 0
    ;;
  detach)
    if [ -n "${OTTTO_NOTARIZE_TEST_HDIUTIL_DETACH_SLEEP:-}" ]; then
      sleep "$OTTTO_NOTARIZE_TEST_HDIUTIL_DETACH_SLEEP"
    fi
    : > "${OTTTO_NOTARIZE_TEST_HDIUTIL_STATE:?hdiutil state required}"
    exit 0
    ;;
esac
dest=""
for arg in "$@"; do
  dest="$arg"
done
printf 'rebuilt dmg\n' > "$dest"
if [ "${1:-}" = "create" ] && [ -n "${OTTTO_NOTARIZE_TEST_HDIUTIL_STATE:-}" ]; then
  printf '================================================\nimage-path      : %s\n/dev/disk99\tGUID_partition_scheme\n' "$dest" > "$OTTTO_NOTARIZE_TEST_HDIUTIL_STATE"
fi
exit 0
SH
chmod +x "$FAKE_BIN/hdiutil"

make_artifact() {
  local path="$1"
  printf 'artifact:%s\n' "$(basename "$path")" > "$path"
}

# Manifests name artifacts by filename beside the manifest. The script runs
# from an unrelated directory and must still resolve them there.
ELSEWHERE="$TMP_DIR/elsewhere"
mkdir -p "$ELSEWHERE"
cd "$ELSEWHERE"
APP_DMG="$TMP_DIR/Ottto-macos-arm64.dmg"
APP_BUNDLE="$TMP_DIR/Ottto.app"
CLI_ZIP="$TMP_DIR/ottto-macos-arm64.zip"
CLI_BIN="$TMP_DIR/ottto"
DAEMON_ZIP="$TMP_DIR/ottto-service-macos-arm64.zip"
DAEMON_BIN="$TMP_DIR/ottto-service"
mkdir -p "$APP_BUNDLE/Contents"
make_artifact "$APP_DMG"
make_artifact "$APP_BUNDLE/Ottto"
make_artifact "$CLI_ZIP"
make_artifact "$CLI_BIN"
make_artifact "$DAEMON_ZIP"
make_artifact "$DAEMON_BIN"

sha256_file() {
  shasum -a 256 "$1" | awk '{print $1}'
}

write_manifest() {
  local manifest="$1"
  jq -n \
    --arg app_dmg "$(basename "$APP_DMG")" \
    --arg app_bundle "$(basename "$APP_BUNDLE")" \
    --arg app_sha "$(sha256_file "$APP_DMG")" \
    --arg cli_zip "$(basename "$CLI_ZIP")" \
    --arg cli_bin "$(basename "$CLI_BIN")" \
    --arg cli_sha "$(sha256_file "$CLI_ZIP")" \
    --arg daemon_zip "$(basename "$DAEMON_ZIP")" \
    --arg daemon_bin "$(basename "$DAEMON_BIN")" \
    --arg daemon_sha "$(sha256_file "$DAEMON_ZIP")" \
    '{
      schema_version: 1,
      product: "ottto-local-platform",
      version: "0.1.0",
      channel: "stable",
      commit: "abcdef123456",
      generated_at: "2026-05-20T00:00:00Z",
      artifacts: [
        {
          name: "Ottto.app",
          kind: "macos_app",
          platform: "macos",
          arch: "arm64",
          path: $app_dmg,
          url: "https://install.ottto.net/ottto-local-platform/releases/stable/0.1.0/Ottto-macos-arm64.dmg",
          verification_path: $app_bundle,
          sha256: $app_sha,
          signed: true,
          notarized: false,
          gatekeeper_assessed: false
        },
        {
          name: "ottto",
          kind: "cli",
          platform: "macos",
          arch: "arm64",
          path: $cli_zip,
          url: "https://install.ottto.net/ottto-local-platform/releases/stable/0.1.0/ottto-macos-arm64.zip",
          verification_path: $cli_bin,
          sha256: $cli_sha,
          signed: true,
          notarized: false,
          gatekeeper_assessed: false
        },
        {
          name: "ottto-service",
          kind: "daemon",
          platform: "macos",
          arch: "arm64",
          path: $daemon_zip,
          url: "https://install.ottto.net/ottto-local-platform/releases/stable/0.1.0/ottto-service-macos-arm64.zip",
          verification_path: $daemon_bin,
          sha256: $daemon_sha,
          signed: true,
          notarized: false,
          gatekeeper_assessed: false
        }
      ]
    }' > "$manifest"
}

MANIFEST="$TMP_DIR/release-manifest.json"
LOG="$TMP_DIR/commands.log"
write_manifest "$MANIFEST"

OTTTO_NOTARIZE_TEST_LOG="$LOG" \
  PATH="$FAKE_BIN:$PATH" \
  "$NOTARIZE" \
    --manifest "$MANIFEST" \
    --keychain-profile TEST_PROFILE \
    --artifact-kind cli \
    --artifact-name ottto-service >/dev/null

if [[ "$(jq -r '.artifacts[0].notarized' "$MANIFEST")" != "false" ]]; then
  echo "Expected unselected app artifact to remain not notarized" >&2
  exit 1
fi
if [[ "$(jq -r '.artifacts[1].notarized' "$MANIFEST")" != "true" ]]; then
  echo "Expected CLI artifact to be marked notarized" >&2
  exit 1
fi
if [[ "$(jq -r '.artifacts[2].gatekeeper_assessed' "$MANIFEST")" != "true" ]]; then
  echo "Expected daemon artifact to be marked Gatekeeper assessed" >&2
  exit 1
fi
if grep -q "Ottto-macos-arm64.dmg" "$LOG"; then
  echo "Expected artifact filter to avoid resubmitting app DMG" >&2
  exit 1
fi
if ! grep -q "ottto-macos-arm64.zip" "$LOG"; then
  echo "Expected artifact filter to submit CLI ZIP" >&2
  exit 1
fi
if ! grep -q "ottto-service-macos-arm64.zip" "$LOG"; then
  echo "Expected artifact filter to submit daemon ZIP" >&2
  exit 1
fi
if ! grep -q "spctl --assess --type install .*ottto$" "$LOG"; then
  echo "Expected CLI Gatekeeper assessment to use install policy" >&2
  exit 1
fi
if ! grep -q "spctl --assess --type install .*ottto-service$" "$LOG"; then
  echo "Expected daemon Gatekeeper assessment to use install policy" >&2
  exit 1
fi
RELEASE_DIR="$(cd "$TMP_DIR" && pwd -P)"
if ! grep -Fq "notarytool submit $RELEASE_DIR/ottto-macos-arm64.zip " "$LOG" ||
  ! grep -Fq "codesign --verify --strict --verbose=2 $RELEASE_DIR/ottto-service" "$LOG"; then
  echo "Expected artifacts to resolve beside the manifest, not in the working directory" >&2
  exit 1
fi
if [[ "$(jq -r '.artifacts[1].sha256' "$MANIFEST")" != "$(sha256_file "$CLI_ZIP")" ]]; then
  echo "Expected the CLI hash to be recorded from the file beside the manifest" >&2
  exit 1
fi

# A manifest that names a host path, a traversal or a symlink is refused.
for bad_ref in "$CLI_ZIP" "../$(basename "$TMP_DIR")/ottto-macos-arm64.zip" "linked-cli.zip"; do
  ln -sf ottto-macos-arm64.zip "$TMP_DIR/linked-cli.zip"
  jq --arg ref "$bad_ref" '.artifacts[1].path = $ref' "$MANIFEST" > "$TMP_DIR/bad-ref-manifest.json"
  if OTTTO_NOTARIZE_TEST_LOG="$TMP_DIR/bad-ref.log" \
    PATH="$FAKE_BIN:$PATH" \
    "$NOTARIZE" \
      --manifest "$TMP_DIR/bad-ref-manifest.json" \
      --keychain-profile TEST_PROFILE \
      --artifact-kind cli >"$TMP_DIR/bad-ref.out" 2>&1; then
    echo "Expected notarize to refuse artifact path $bad_ref" >&2
    exit 1
  fi
  grep -Fq "must be a release filename beside the manifest" "$TMP_DIR/bad-ref.out" || {
    echo "Notarize did not explain the refused artifact path: $(cat "$TMP_DIR/bad-ref.out")" >&2
    exit 1
  }
done

APP_MANIFEST="$TMP_DIR/app-manifest.json"
APP_LOG="$TMP_DIR/app.log"
APP_TOUCH_STATE="$TMP_DIR/app-touch-state"
APP_HDIUTIL_STATE="$TMP_DIR/app-hdiutil-state"
write_manifest "$APP_MANIFEST"
OTTTO_NOTARIZE_TEST_TOUCH_PROVENANCE_FAIL=1 \
  OTTTO_NOTARIZE_TEST_TOUCH_STATE="$APP_TOUCH_STATE" \
  OTTTO_NOTARIZE_TEST_HDIUTIL_STATE="$APP_HDIUTIL_STATE" \
  OTTTO_MACOS_CODESIGN_IDENTITY="Developer ID Application: Test" \
  OTTTO_NOTARY_PROCESS_TIMEOUT_SECONDS=30 \
  OTTTO_NOTARIZE_TEST_LOG="$APP_LOG" \
  PATH="$FAKE_BIN:$PATH" \
  "$NOTARIZE" \
    --manifest "$APP_MANIFEST" \
    --keychain-profile TEST_PROFILE \
    --timeout 1m \
    --artifact-name Ottto.app >/dev/null

if ! grep -q "ditto -c -k --keepParent .*Ottto.app .*ottto-app-notary.*\\.zip" "$APP_LOG"; then
  echo "Expected app bundle to be zipped for notarization before DMG rebuild" >&2
  exit 1
fi
if ! grep -q "touch .*Ottto.app/Contents/CodeResources" "$APP_LOG"; then
  echo "Expected app staple preparation to create a CodeResources placeholder" >&2
  exit 1
fi
if ! grep -q "xattr -d com.apple.provenance .*Ottto.app/Contents" "$APP_LOG"; then
  echo "Expected app staple preparation to clear provenance xattr after placeholder creation failure" >&2
  exit 1
fi
if grep -q "ditto --noextattr --noacl" "$APP_LOG"; then
  echo "Expected no unlaunched-copy restage when clearing provenance makes the app writable" >&2
  exit 1
fi

LAUNCHED_DIR="$TMP_DIR/launched"
LAUNCHED_BUNDLE="$LAUNCHED_DIR/Ottto.app"
LAUNCHED_MANIFEST="$LAUNCHED_DIR/release-manifest.json"
LAUNCHED_LOG="$TMP_DIR/launched.log"
mkdir -p "$LAUNCHED_BUNDLE/Contents"
make_artifact "$LAUNCHED_BUNDLE/Ottto"
make_artifact "$LAUNCHED_DIR/Ottto-macos-arm64.dmg"
: > "$LAUNCHED_BUNDLE/.test-launched"
cp "$APP_MANIFEST" "$LAUNCHED_MANIFEST"
OTTTO_NOTARIZE_TEST_TOUCH_LAUNCHED_FAIL=1 \
  OTTTO_NOTARIZE_TEST_HDIUTIL_STATE="$TMP_DIR/launched-hdiutil-state" \
  OTTTO_MACOS_CODESIGN_IDENTITY="Developer ID Application: Test" \
  OTTTO_NOTARY_PROCESS_TIMEOUT_SECONDS=30 \
  OTTTO_NOTARIZE_TEST_LOG="$LAUNCHED_LOG" \
  PATH="$FAKE_BIN:$PATH" \
  "$NOTARIZE" \
    --manifest "$LAUNCHED_MANIFEST" \
    --keychain-profile TEST_PROFILE \
    --timeout 1m \
    --artifact-name Ottto.app >/dev/null
if ! grep -q "ditto --noextattr --noacl .*launched/Ottto.app .*launched/Ottto.app.staple-fresh" "$LAUNCHED_LOG"; then
  echo "Expected a launched app bundle to be restaged from an unlaunched copy before stapling" >&2
  exit 1
fi
if [[ ! -f "$LAUNCHED_BUNDLE/Contents/CodeResources" || -e "$LAUNCHED_BUNDLE/.test-launched" ]]; then
  echo "Expected the unlaunched copy to replace the launched bundle and receive the staple placeholder" >&2
  exit 1
fi
if [[ -e "$LAUNCHED_DIR/Ottto.app.launched" || -e "$LAUNCHED_DIR/Ottto.app.staple-fresh" ]]; then
  echo "Expected restage scratch bundles to be removed" >&2
  exit 1
fi
restage_line="$(grep -n "ditto --noextattr" "$LAUNCHED_LOG" | head -1 | cut -d: -f1)"
staple_line="$(grep -n "stapler staple .*launched/Ottto.app$" "$LAUNCHED_LOG" | head -1 | cut -d: -f1)"
if [[ -z "$restage_line" || -z "$staple_line" || "$restage_line" -ge "$staple_line" ]]; then
  echo "Expected the restage to happen before the app is stapled" >&2
  exit 1
fi
if ! grep -q "hdiutil create -volname Ottto -srcfolder .* -ov -format UDZO .*Ottto-macos-arm64.dmg" "$APP_LOG"; then
  echo "Expected app DMG to be rebuilt after app stapling" >&2
  exit 1
fi
if ! grep -q "hdiutil create -volname Ottto -srcfolder .* -mode 0755 -ov -format UDZO .*Ottto-macos-arm64.dmg" "$APP_LOG"; then
  echo "Expected the rebuilt app DMG's volume root to be mode 0755 (the staging folder is private)" >&2
  exit 1
fi
if ! grep -q "codesign --force --timestamp --sign Developer ID Application: Test .*Ottto-macos-arm64.dmg" "$APP_LOG"; then
  echo "Expected rebuilt app DMG to be signed before notarization" >&2
  exit 1
fi
if ! grep -q "hdiutil detach /dev/disk99" "$APP_LOG"; then
  echo "Expected a leaked rebuilt DMG attachment to be detached before notarization" >&2
  exit 1
fi
detach_line="$(grep -n "hdiutil detach /dev/disk99" "$APP_LOG" | head -1 | cut -d: -f1)"
dmg_submit_line="$(grep -n "notarytool submit .*Ottto-macos-arm64.dmg" "$APP_LOG" | head -1 | cut -d: -f1)"
if [[ -z "$detach_line" || -z "$dmg_submit_line" || "$detach_line" -ge "$dmg_submit_line" ]]; then
  echo "Expected leaked DMG attachment cleanup before notarytool submission" >&2
  exit 1
fi
if [[ "$(grep -c "notarytool submit" "$APP_LOG")" -ne 2 ]]; then
  echo "Expected app bundle zip and rebuilt DMG to be submitted for notarization" >&2
  exit 1
fi
if ! grep -q "notarytool submit .* --wait --timeout 1m" "$APP_LOG"; then
  echo "Expected notarytool wait timeout to be preserved inside the whole-process bound" >&2
  exit 1
fi
if [[ "$(jq -r '.artifacts[0].notarized' "$APP_MANIFEST")" != "true" ]]; then
  echo "Expected app artifact to be marked notarized" >&2
  exit 1
fi

TIMEOUT_MANIFEST="$TMP_DIR/timeout-manifest.json"
write_manifest "$TIMEOUT_MANIFEST"
if OTTTO_NOTARIZE_TEST_XCRUN_SLEEP=5 \
  OTTTO_NOTARY_PROCESS_TIMEOUT_SECONDS=1 \
  OTTTO_NOTARIZE_TEST_LOG="$TMP_DIR/timeout.log" \
  PATH="$FAKE_BIN:$PATH" \
  "$NOTARIZE" \
    --manifest "$TIMEOUT_MANIFEST" \
    --keychain-profile TEST_PROFILE \
    --artifact-kind cli >/dev/null 2>&1; then
  echo "Expected whole-process timeout to terminate a stuck notarytool preflight" >&2
  exit 1
fi

DETACH_TIMEOUT_MANIFEST="$TMP_DIR/detach-timeout-manifest.json"
DETACH_TIMEOUT_STATE="$TMP_DIR/detach-timeout-hdiutil-state"
write_manifest "$DETACH_TIMEOUT_MANIFEST"
if OTTTO_NOTARIZE_TEST_HDIUTIL_STATE="$DETACH_TIMEOUT_STATE" \
  OTTTO_NOTARIZE_TEST_HDIUTIL_DETACH_SLEEP=5 \
  OTTTO_DISK_IMAGE_COMMAND_TIMEOUT_SECONDS=1 \
  OTTTO_MACOS_CODESIGN_IDENTITY="Developer ID Application: Test" \
  OTTTO_NOTARIZE_TEST_LOG="$TMP_DIR/detach-timeout.log" \
  PATH="$FAKE_BIN:$PATH" \
  "$NOTARIZE" \
    --manifest "$DETACH_TIMEOUT_MANIFEST" \
    --keychain-profile TEST_PROFILE \
    --artifact-name Ottto.app >/dev/null 2>&1; then
  echo "Expected a stuck disk image detach to hit its process-group timeout" >&2
  exit 1
fi

NO_MATCH_MANIFEST="$TMP_DIR/no-match-manifest.json"
write_manifest "$NO_MATCH_MANIFEST"
if OTTTO_NOTARIZE_TEST_LOG="$TMP_DIR/no-match.log" \
  PATH="$FAKE_BIN:$PATH" \
  "$NOTARIZE" \
    --manifest "$NO_MATCH_MANIFEST" \
    --keychain-profile TEST_PROFILE \
    --artifact-name missing >/dev/null 2>&1; then
  echo "Expected missing artifact filter to fail" >&2
  exit 1
fi

VALIDATE_ONLY_MANIFEST="$TMP_DIR/validate-only-manifest.json"
VALIDATE_ONLY_LOG="$TMP_DIR/validate-only.log"
write_manifest "$VALIDATE_ONLY_MANIFEST"
OTTTO_NOTARIZE_TEST_LOG="$VALIDATE_ONLY_LOG" \
  PATH="$FAKE_BIN:$PATH" \
  "$NOTARIZE" \
    --manifest "$VALIDATE_ONLY_MANIFEST" \
    --artifact-name Ottto.app \
    --validate-only >/dev/null

if grep -q "notarytool submit" "$VALIDATE_ONLY_LOG"; then
  echo "Expected validate-only mode not to submit to notarytool" >&2
  exit 1
fi
if ! grep -q "stapler staple .*Ottto-macos-arm64.dmg" "$VALIDATE_ONLY_LOG"; then
  echo "Expected validate-only mode to staple the selected app DMG" >&2
  exit 1
fi
if ! grep -q "spctl --assess --type execute .*Ottto.app$" "$VALIDATE_ONLY_LOG"; then
  echo "Expected app Gatekeeper assessment to use execute policy" >&2
  exit 1
fi
# [behaviour] The stapled app passes the launch-time checks (embedded profile
# included) before it is marked notarized; helpers are not app bundles.
if ! grep -q "syspolicy_check distribution .*Ottto.app$" "$VALIDATE_ONLY_LOG" ||
  grep -q "syspolicy_check distribution .*ottto$" "$VALIDATE_ONLY_LOG"; then
  echo "Expected syspolicy_check distribution on the app only" >&2
  exit 1
fi
if [[ "$(jq -r '.artifacts[0].notarized' "$VALIDATE_ONLY_MANIFEST")" != "true" ]]; then
  echo "Expected validate-only app artifact to be marked notarized" >&2
  exit 1
fi
if [[ "$(jq -r '.artifacts[1].notarized' "$VALIDATE_ONLY_MANIFEST")" != "false" ]]; then
  echo "Expected unselected CLI artifact to remain not notarized" >&2
  exit 1
fi

# With a privacy policy set, each archive is sealed and checked first. An
# archive the gate refuses never reaches notarytool, and the gate's output
# never names a marker.
GATE_WORK="$TMP_DIR/privacy-work"
mkdir -m 700 "$GATE_WORK"
GATE_MARKERS="$(printf 'id:%s\nsynthetic-marker-value\n' 0123456789abcdef0123456789abcdef)"
GATE_MARKERS_SHA="$(printf '%s\n' "$GATE_MARKERS" | shasum -a 256 | awk '{print $1}')"
GATE_LEAF="$(printf '%064d' 0)"
GATE_POLICY="{\"version\":1,\"mode\":\"rehearsal\",\"advisory_xattrs\":[],\"leaf_sha256\":[\"$GATE_LEAF\"],\"markers_sha256\":\"$GATE_MARKERS_SHA\"}"
GATE_MANIFEST="$TMP_DIR/gate-manifest.json"
GATE_LOG="$TMP_DIR/gate.log"
write_manifest "$GATE_MANIFEST"
if OTTTO_NOTARIZE_TEST_LOG="$GATE_LOG" \
  OTTTO_RELEASE_PRIVACY_POLICY="$GATE_POLICY" \
  OTTTO_PRIVACY_MARKERS="$GATE_MARKERS" \
  OTTTO_PRIVACY_WORK="$GATE_WORK" \
  PATH="$FAKE_BIN:$PATH" \
  "$NOTARIZE" \
    --manifest "$GATE_MANIFEST" \
    --keychain-profile TEST_PROFILE \
    --artifact-kind cli >"$TMP_DIR/gate.out" 2>&1; then
  echo "Expected the privacy gate to refuse a malformed CLI ZIP" >&2
  exit 1
fi
if grep -q "notarytool submit" "$GATE_LOG" 2>/dev/null; then
  echo "A refused archive reached notarytool" >&2
  exit 1
fi
grep -Fq "Release privacy gate refused cli_zip" "$TMP_DIR/gate.out" || {
  echo "Notarize did not report the privacy gate refusal" >&2
  exit 1
}
if grep -Fq "synthetic-marker-value" "$TMP_DIR/gate.out"; then
  echo "The privacy gate output named a marker" >&2
  exit 1
fi
if OTTTO_NOTARIZE_TEST_LOG="$GATE_LOG" \
  OTTTO_RELEASE_PRIVACY_POLICY="$GATE_POLICY" \
  PATH="$FAKE_BIN:$PATH" \
  "$NOTARIZE" \
    --manifest "$GATE_MANIFEST" \
    --keychain-profile TEST_PROFILE \
    --artifact-kind cli >/dev/null 2>&1; then
  echo "Expected notarize to refuse a privacy policy without a marker list" >&2
  exit 1
fi
# [behaviour] An app macOS would refuse to launch (for example a provisioning
# profile it rejects) stops notarization before the manifest says notarized.
REFUSED_MANIFEST="$TMP_DIR/syspolicy-refused-manifest.json"
write_manifest "$REFUSED_MANIFEST"
if OTTTO_NOTARIZE_TEST_LOG="$TMP_DIR/syspolicy-refused.log" \
  OTTTO_NOTARIZE_TEST_SYSPOLICY_STATUS=1 \
  PATH="$FAKE_BIN:$PATH" \
  "$NOTARIZE" \
    --manifest "$REFUSED_MANIFEST" \
    --artifact-name Ottto.app \
    --validate-only >"$TMP_DIR/syspolicy-refused.out" 2>&1; then
  echo "Expected a syspolicy_check distribution refusal to fail notarization" >&2
  exit 1
fi
grep -Fq "syspolicy_check distribution refused Ottto.app" "$TMP_DIR/syspolicy-refused.out" || {
  echo "Notarization did not report the syspolicy_check refusal: $(cat "$TMP_DIR/syspolicy-refused.out")" >&2
  exit 1
}
# [behaviour] The refusal is the last typed status line, after the checks that
# passed, so a quiet release step still names the check that failed.
if [[ "$(grep '^check: ' "$TMP_DIR/syspolicy-refused.out")" != "check: name=signature-verifies result=pass detail=macos_app
check: name=stapler-staple result=pass detail=disk-image
check: name=stapler-validate result=pass detail=disk-image
check: name=stapler-staple result=pass detail=app-final
check: name=stapler-validate result=pass detail=app-final
check: name=gatekeeper-assessment result=pass detail=macos_app
check: name=syspolicy-distribution result=fail
check: name=notary-phase result=fail reason=assessment" ]]; then
  echo "Notarization did not report its checks as status lines: $(cat "$TMP_DIR/syspolicy-refused.out")" >&2
  exit 1
fi
if [[ "$(jq -r '.artifacts[0].notarized' "$REFUSED_MANIFEST")" != "false" ]]; then
  echo "A refused app must not be marked notarized" >&2
  exit 1
fi
# [behaviour] An option without its value is a usage error that fails, also
# under the system bash with the helper's exit trap in place.
for system_bash in /bin/bash bash; do
  if "$system_bash" "$NOTARIZE" --manifest >/dev/null 2>&1 ||
    "$system_bash" "$NOTARIZE" --manifest "$REFUSED_MANIFEST" --artifact-name >/dev/null 2>&1 ||
    "$system_bash" "$NOTARIZE" --manifest "$REFUSED_MANIFEST" --artifact-kind "" >/dev/null 2>&1; then
    echo "Expected notarize to refuse an option without a value ($system_bash)" >&2
    exit 1
  fi
done
# [behaviour] A status line carries a fixed label for the artifact kind. A
# manifest's own kind is data and never reaches the log, even when it would
# pass as a plain token.
OTHER_KIND_MANIFEST="$TMP_DIR/other-kind-manifest.json"
write_manifest "$OTHER_KIND_MANIFEST"
jq '.artifacts[1].kind = "release-host-01"' "$OTHER_KIND_MANIFEST" > "$OTHER_KIND_MANIFEST.next"
mv "$OTHER_KIND_MANIFEST.next" "$OTHER_KIND_MANIFEST"
OTTTO_NOTARIZE_TEST_LOG="$TMP_DIR/other-kind.log" \
  PATH="$FAKE_BIN:$PATH" \
  "$NOTARIZE" \
    --manifest "$OTHER_KIND_MANIFEST" \
    --artifact-name ottto \
    --validate-only >"$TMP_DIR/other-kind.out" 2>&1 || {
    echo "Expected validate-only to accept the fixture helper: $(cat "$TMP_DIR/other-kind.out")" >&2
    exit 1
  }
if [[ "$(grep '^check: ' "$TMP_DIR/other-kind.out")" != "check: name=signature-verifies result=pass detail=other
check: name=gatekeeper-assessment result=pass detail=other" ]] ||
  grep -Fq "release-host-01" "$TMP_DIR/other-kind.out"; then
  echo "A status line must not print a manifest's own kind: $(cat "$TMP_DIR/other-kind.out")" >&2
  exit 1
fi

chflags -R nouchg "$GATE_WORK" 2>/dev/null || true

echo "macos_notarize artifact filter tests passed"

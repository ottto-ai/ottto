#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SIGNER="$ROOT/scripts/macos_manifest_signature.sh"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

mock_bin="$TMP_DIR/bin"
mkdir -p "$mock_bin"

# Mock `security`: find-certificate accepts any Developer ID Application identity (the
# keychain holds the cert), and `cms` round-trips a fake signature whose first line is
# "SIGNER=<identity>" followed by the manifest payload.
cat > "$mock_bin/security" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == "find-certificate" ]]; then
  identity=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -c) identity="${2:?}"; shift 2 ;;
      -p) shift ;;
      -k) shift 2 ;;
      find-certificate) shift ;;
      *) echo "unexpected security find-certificate option: $1" >&2; exit 2 ;;
    esac
  done
  # Simulate "the expected Developer ID exists in the keychain" for any Developer ID.
  if [[ "$identity" != Developer\ ID\ Application:* ]]; then
    exit 1
  fi
  printf 'mock certificate for %s\n' "$identity"
  exit 0
fi
if [[ "$1" != "cms" ]]; then
  echo "unexpected security command: $*" >&2
  exit 2
fi
shift
mode=""; input=""; output=""; identity=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -S|-D) mode="$1"; shift ;;
    -i) input="${2:?}"; shift 2 ;;
    -o) output="${2:?}"; shift 2 ;;
    -N) identity="${2:?}"; shift 2 ;;
    -H|-u|-k) shift 2 ;;
    -G|-v) shift ;;
    *) echo "unexpected security cms option: $1" >&2; exit 2 ;;
  esac
done
test -n "$mode"; test -n "$input"
if [[ "$mode" == "-S" ]]; then
  test -n "$output"; test -n "$identity"
  # A key whose access control needs a prompt: the real tool waits forever.
  if [[ -n "${MOCK_SECURITY_CMS_HANG:-}" ]]; then sleep 60; fi
  { printf 'SIGNER=%s\n' "$identity"; cat "$input"; } > "$output"
elif [[ "$mode" == "-D" ]]; then
  # Decode = strip the SIGNER marker line, leaving the manifest payload.
  if [[ -n "$output" ]]; then tail -n +2 "$input" > "$output"; else tail -n +2 "$input"; fi
else
  exit 2
fi
MOCK
chmod +x "$mock_bin/security"

# Mock `openssl`: `cms -verify -signer <out>` extracts the *real* signer from the fake
# signature's SIGNER= line; `x509 -subject` renders that into a certificate subject.
cat > "$mock_bin/openssl" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
sub="${1:?}"; shift
case "$sub" in
  cms)
    input=""; signer=""; output=""
    while [[ $# -gt 0 ]]; do
      case "$1" in
        -in) input="${2:?}"; shift 2 ;;
        -signer) signer="${2:?}"; shift 2 ;;
        -out) output="${2:?}"; shift 2 ;;
        -inform) shift 2 ;;
        -verify|-noverify) shift ;;
        *) echo "unexpected openssl cms option: $1" >&2; exit 2 ;;
      esac
    done
    test -n "$input"; test -n "$signer"
    # The signer cert is identified by the SIGNER= marker line of the signature.
    head -n 1 "$input" > "$signer"
    if [[ -n "$output" ]]; then tail -n +2 "$input" > "$output"; fi
    exit 0
    ;;
  x509)
    input=""; der=""
    while [[ $# -gt 0 ]]; do
      case "$1" in
        -in) input="${2:?}"; shift 2 ;;
        -noout|-subject) shift ;;
        -outform) der="${2:?}"; shift 2 ;;
        *) echo "unexpected openssl x509 option: $1" >&2; exit 2 ;;
      esac
    done
    test -n "$input"
    # The "DER" of the fake certificate is its SIGNER= line.
    if [[ "$der" == DER ]]; then cat "$input"; exit 0; fi
    id="$(sed -n 's/^SIGNER=//p' "$input")"
    printf 'subject= /UID=TEAM/CN=%s/OU=TEAM/O=Org/C=US\n' "$id"
    exit 0
    ;;
  *) echo "unexpected openssl subcommand: $sub" >&2; exit 2 ;;
esac
MOCK
chmod +x "$mock_bin/openssl"

export PATH="$mock_bin:$PATH"

manifest="$TMP_DIR/release-manifest.json"
signature="$TMP_DIR/release-manifest.json.sig"
printf '{"schema_version":1,"product":"ottto-local-platform"}\n' > "$manifest"

# Non-Developer ID identity is rejected at sign time.
if "$SIGNER" sign \
  --manifest "$manifest" \
  --signature "$signature" \
  --identity "Apple Development: Example" >/dev/null 2>&1; then
  echo "Expected non-Developer ID signing identity to fail" >&2
  exit 1
fi

"$SIGNER" sign \
  --manifest "$manifest" \
  --signature "$signature" \
  --identity "Developer ID Application: Ottto Inc (TEAMID1234)" >/dev/null
test -f "$signature"

# Happy path: signer matches the expected identity.
"$SIGNER" verify \
  --manifest "$manifest" \
  --signature "$signature" \
  --identity "Developer ID Application: Ottto Inc (TEAMID1234)" >/dev/null

# Origin binding: a different Developer ID (present in the keychain) must still fail
# because the *actual signer* of the signature is not the expected identity.
if "$SIGNER" verify \
  --manifest "$manifest" \
  --signature "$signature" \
  --identity "Developer ID Application: Evil Example (EVILTEAM)" >/dev/null 2>&1; then
  echo "Expected signature verification to fail for the wrong Developer ID signer" >&2
  exit 1
fi

# Leaf pin: the actual signer's certificate digest replaces the keychain identity.
good_leaf="$(printf 'SIGNER=%s\n' "Developer ID Application: Ottto Inc (TEAMID1234)" | shasum -a 256 | awk '{print $1}')"
"$SIGNER" verify \
  --manifest "$manifest" \
  --signature "$signature" \
  --leaf-sha256 "$(printf '%064d' 0)" \
  --leaf-sha256 "$good_leaf" >/dev/null
if "$SIGNER" verify \
  --manifest "$manifest" \
  --signature "$signature" \
  --leaf-sha256 "$(printf '%064d' 0)" >/dev/null 2>&1; then
  echo "Expected signature verification to fail for an unpinned signer certificate" >&2
  exit 1
fi

# Payload integrity: a mutated manifest must fail the byte-equality check.
printf '{"schema_version":1,"product":"changed"}\n' > "$manifest"
if "$SIGNER" verify \
  --manifest "$manifest" \
  --signature "$signature" \
  --identity "Developer ID Application: Ottto Inc (TEAMID1234)" >/dev/null 2>&1; then
  echo "Expected signature verification to fail after manifest mutation" >&2
  exit 1
fi

# --- the cms -S timeout and the probe ---------------------------------------
probe_out="$TMP_DIR/probe.out"
if PATH="$mock_bin:$PATH" "$SIGNER" probe --identity "Developer ID Application: Example Test (TEAMID1234)" > "$probe_out" 2>&1 &&
   grep -qx "Manifest signing probe: PASS" "$probe_out"; then :; else
  cat "$probe_out" >&2; echo "the probe must pass with a usable key" >&2; exit 1
fi
start=$SECONDS; rc=0
MOCK_SECURITY_CMS_HANG=1 OTTTO_MANIFEST_SIGN_TIMEOUT_SECONDS=2 PATH="$mock_bin:$PATH" \
  "$SIGNER" probe --identity "Developer ID Application: Example Test (TEAMID1234)" > "$probe_out" 2>&1 || rc=$?
if [[ "$rc" != 3 ]] || ! grep -q "^manifest_sign_keychain_authorization: " "$probe_out" || (( SECONDS - start > 20 )); then
  cat "$probe_out" >&2; echo "a hanging security cms must fail the probe with the named code in time (rc=$rc)" >&2; exit 1
fi
quiet_out="$TMP_DIR/quiet.out"; rc=0
MOCK_SECURITY_CMS_HANG=1 OTTTO_MANIFEST_SIGN_TIMEOUT_SECONDS=2 PATH="$mock_bin:$PATH" \
  "$ROOT/scripts/macos_quiet_step.sh" "manifest sign probe" "$SIGNER" probe \
  --identity "Developer ID Application: Example Test (TEAMID1234)" > "$quiet_out" 2>&1 || rc=$?
if [[ "$rc" != 3 ]] || ! grep -qx "manifest_sign_keychain_authorization" "$quiet_out" ||
   ! grep -qx "manifest sign probe: failed (exit 3)" "$quiet_out"; then
  cat "$quiet_out" >&2; echo "the job log must name the signing timeout through the status fd (rc=$rc)" >&2; exit 1
fi
hang_manifest="$TMP_DIR/hang-manifest.json"; printf '{"x":1}\n' > "$hang_manifest"
rc=0
MOCK_SECURITY_CMS_HANG=1 OTTTO_MANIFEST_SIGN_TIMEOUT_SECONDS=2 PATH="$mock_bin:$PATH" \
  "$SIGNER" sign --manifest "$hang_manifest" --identity "Developer ID Application: Example Test (TEAMID1234)" > "$probe_out" 2>&1 || rc=$?
if [[ "$rc" != 3 ]] || ! grep -q "^manifest_sign_keychain_authorization: " "$probe_out"; then
  cat "$probe_out" >&2; echo "a hanging security cms must fail sign with the named code (rc=$rc)" >&2; exit 1
fi
for bad in 0 abc 10000; do
  rc=0
  OTTTO_MANIFEST_SIGN_TIMEOUT_SECONDS="$bad" PATH="$mock_bin:$PATH" \
    "$SIGNER" probe --identity "Developer ID Application: Example Test (TEAMID1234)" > "$probe_out" 2>&1 || rc=$?
  [[ "$rc" == 2 ]] || { echo "timeout $bad must be refused (rc=$rc)" >&2; exit 1; }
done
rc=0
PATH="$mock_bin:$PATH" "$SIGNER" probe --manifest "$hang_manifest" --identity "Developer ID Application: Example Test (TEAMID1234)" > "$probe_out" 2>&1 || rc=$?
[[ "$rc" == 2 ]] || { echo "probe must refuse --manifest (rc=$rc)" >&2; exit 1; }

echo "macos_manifest_signature tests passed"

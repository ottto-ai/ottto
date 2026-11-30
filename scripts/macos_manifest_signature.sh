#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=scripts/macos_run_with_timeout.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/macos_run_with_timeout.sh"

MODE=""
MANIFEST=""
SIGNATURE=""
IDENTITY="${OTTTO_MACOS_CODESIGN_IDENTITY:-}"
KEYCHAIN=""
LEAF_PINS=()

usage() {
  cat <<'USAGE'
Usage: macos_manifest_signature.sh <sign|verify> --manifest <release-manifest.json> [options]
       macos_manifest_signature.sh probe --identity <name> [--keychain <path>]

Signs release-manifest.json with a Developer ID-backed CMS signature and
verifies that release-manifest.json.sig decodes to exactly the manifest bytes
and is signed by the expected Developer ID identity.

probe signs a throwaway blob the same way, so a signing key that cannot be
used without a prompt fails at the start of a release, not at its end.
`security cms -S` runs with a timeout (OTTTO_MANIFEST_SIGN_TIMEOUT_SECONDS,
default 120): a key whose access control does not allow /usr/bin/security
waits for a keychain prompt that a runner with no screen cannot answer.

Options:
  --signature <path>  Signature path. Default: <manifest>.sig
  --identity <name>   Expected Developer ID Application identity for signing and verification.
  --keychain <path>   Optional keychain used by security cms/find-certificate.
  --leaf-sha256 <hex> verify only: accept the signature when the actual
                      signer's certificate (DER) has this SHA-256, instead of
                      matching --identity in a keychain. Needs no signing
                      identity on the machine. May be given twice (rotation).
  -h, --help          Show help.
USAGE
}

if [[ $# -gt 0 ]]; then
  MODE="$1"
  shift
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --manifest)
      MANIFEST="${2:?--manifest requires a value}"
      shift 2
      ;;
    --signature)
      SIGNATURE="${2:?--signature requires a value}"
      shift 2
      ;;
    --identity)
      IDENTITY="${2:?--identity requires a value}"
      shift 2
      ;;
    --keychain)
      KEYCHAIN="${2:?--keychain requires a value}"
      shift 2
      ;;
    --leaf-sha256)
      LEAF_PINS+=("${2:?--leaf-sha256 requires a value}")
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "$MODE" != "sign" && "$MODE" != "verify" && "$MODE" != "probe" ]]; then
  usage >&2
  exit 2
fi
SIGN_TIMEOUT_SECONDS="${OTTTO_MANIFEST_SIGN_TIMEOUT_SECONDS:-120}"
if [[ "$MODE" != "verify" && ! "$SIGN_TIMEOUT_SECONDS" =~ ^[1-9][0-9]{0,3}$ ]]; then
  echo "OTTTO_MANIFEST_SIGN_TIMEOUT_SECONDS must be a whole number of seconds from 1 to 9999" >&2
  exit 2
fi
# Fixed status lines go to OTTTO_STATUS_FD when macos_quiet_step.sh discards
# everything else (so the job log names a signing timeout); otherwise to stderr.
STATUS_FD="${OTTTO_STATUS_FD:-2}"
if [[ ! "$STATUS_FD" =~ ^[0-9]$ ]]; then
  echo "OTTTO_STATUS_FD must be a single-digit file descriptor" >&2
  exit 2
fi
if [[ "$MODE" == "probe" ]]; then
  if [[ -n "$MANIFEST" ]]; then
    echo "probe takes no --manifest" >&2
    exit 2
  fi
elif [[ -z "$MANIFEST" ]]; then
  usage >&2
  exit 2
fi
if [[ -z "$SIGNATURE" && "$MODE" != "probe" ]]; then
  SIGNATURE="$MANIFEST.sig"
fi
if [[ "$MODE" != "probe" && ! -f "$MANIFEST" ]]; then
  echo "Manifest does not exist: $MANIFEST" >&2
  exit 1
fi

require_command() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "Required command not found: $1" >&2
    exit 2
  }
}

require_command cmp
require_command security
require_command openssl
require_command shasum
if [[ "$MODE" != "verify" ]]; then
  require_command perl
fi

security_common_args=(cms)
security_find_args=(find-certificate)
if [[ -n "$KEYCHAIN" ]]; then
  security_common_args+=(-k "$KEYCHAIN")
  # `security cms` accepts `-k <keychain>`, while `security
  # find-certificate` accepts keychains only as positional arguments.
  security_find_args+=("$KEYCHAIN")
fi

validate_developer_id_identity() {
  if [[ -z "$IDENTITY" ]]; then
    echo "Developer ID Application identity is required for $MODE" >&2
    exit 2
  fi
  if [[ "$IDENTITY" != Developer\ ID\ Application:* ]]; then
    echo "Manifest CMS signing identity must be a Developer ID Application identity" >&2
    exit 2
  fi
}

# cms_sign <input> <output>: `security cms -S` under the timeout. A timeout is a
# named failure: the key needs a keychain prompt nobody can answer here.
cms_sign() {
  local rc=0
  run_with_timeout "$SIGN_TIMEOUT_SECONDS" \
    security "${security_common_args[@]}" -S -u 6 -H SHA256 -G -N "$IDENTITY" -i "$1" -o "$2" || rc=$?
  if [[ "$rc" == 124 ]]; then
    echo "manifest_sign_keychain_authorization: security cms did not finish within ${SIGN_TIMEOUT_SECONDS}s; it most likely waits for keychain authorization that this runner cannot show (the key's access control does not allow /usr/bin/security, or the keychain is locked)" >&2
    echo "manifest_sign_keychain_authorization" >&"$STATUS_FD"
    return 3
  fi
  return "$rc"
}

if [[ "$MODE" == "probe" ]]; then
  validate_developer_id_identity
  probe_dir="$(mktemp -d)"
  trap 'rm -rf "$probe_dir"' EXIT
  printf 'ottto manifest signing probe\n' > "$probe_dir/probe.txt"
  cms_sign "$probe_dir/probe.txt" "$probe_dir/probe.sig"
  [[ -s "$probe_dir/probe.sig" ]] || { echo "manifest_sign_probe_empty: security cms wrote no signature" >&2; exit 1; }
  echo "Manifest signing probe: PASS"
  exit 0
fi

if [[ "$MODE" == "sign" ]]; then
  validate_developer_id_identity
  cms_sign "$MANIFEST" "$SIGNATURE"
  echo "Wrote CMS signature: $SIGNATURE"
  exit 0
fi

if [[ ! -f "$SIGNATURE" ]]; then
  echo "Signature does not exist: $SIGNATURE" >&2
  exit 1
fi

if [[ "${#LEAF_PINS[@]}" -gt 2 ]]; then
  echo "At most two --leaf-sha256 pins" >&2
  exit 2
fi
for pin in ${LEAF_PINS[@]+"${LEAF_PINS[@]}"}; do
  if [[ ! "$pin" =~ ^[0-9a-f]{64}$ ]]; then
    echo "--leaf-sha256 must be 64 lowercase hex digits" >&2
    exit 2
  fi
done
if [[ "${#LEAF_PINS[@]}" -eq 0 ]]; then
  validate_developer_id_identity
fi

signer_details="$(mktemp)"
signer_cert="$(mktemp)"
decoded="$(mktemp)"
trap 'rm -f "$signer_details" "$signer_cert" "$decoded"' EXIT

if [[ "${#LEAF_PINS[@]}" -eq 0 ]] && ! security "${security_find_args[@]}" -c "$IDENTITY" -p >/dev/null; then
  echo "Expected Developer ID identity was not found in the keychain: $IDENTITY" >&2
  exit 1
fi
# Decode and cryptographically verify the CMS signature against a trusted object-signing
# chain (certusage 6), capturing the manifest payload for the byte-equality check below.
if ! security "${security_common_args[@]}" -D -u 6 -i "$SIGNATURE" -o "$decoded" 2>"$signer_details"; then
  cat "$signer_details" >&2
  exit 1
fi
# Origin-bind the signature to the expected Developer ID. `security cms -D -v` does not
# emit the signer certificate, so extract the certificate that actually produced the
# signature with openssl: -signer reports the real signer (not every embedded cert), so a
# decoy certificate carrying a matching subject cannot satisfy this check. Then confirm
# the signer's subject is the expected identity.
if ! openssl cms -verify -inform DER -in "$SIGNATURE" -noverify -signer "$signer_cert" -out /dev/null 2>"$signer_details"; then
  cat "$signer_details" >&2
  echo "Failed to extract a CMS signer certificate from signature: $SIGNATURE" >&2
  exit 1
fi
if [[ "${#LEAF_PINS[@]}" -gt 0 ]]; then
  signer_sha="$(openssl x509 -in "$signer_cert" -outform DER 2>/dev/null | shasum -a 256 | awk '{print $1}')"
  pinned="false"
  for pin in "${LEAF_PINS[@]}"; do
    if [[ "$signer_sha" == "$pin" ]]; then
      pinned="true"
    fi
  done
  if [[ "$pinned" != "true" ]]; then
    echo "CMS signer certificate is not a pinned Developer ID leaf" >&2
    exit 1
  fi
elif ! openssl x509 -in "$signer_cert" -noout -subject 2>/dev/null | grep -Fq "$IDENTITY"; then
  echo "CMS signature was not signed by expected identity: $IDENTITY" >&2
  exit 1
fi
if ! cmp -s "$MANIFEST" "$decoded"; then
  echo "CMS signature payload does not match manifest bytes" >&2
  exit 1
fi

echo "Verified CMS signature payload and signer for $MANIFEST"

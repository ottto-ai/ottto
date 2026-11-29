#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/macos_release_archive.sh
source "$ROOT/scripts/macos_release_archive.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "$*" >&2
  exit 1
}

mode_of() {
  python3 -I -c 'import os, stat, sys; print(oct(stat.S_IMODE(os.lstat(sys.argv[1]).st_mode))[2:])' "$1"
}

# [behaviour] ottto_release_normalize_modes sets folders and executables to
# 0755 and other files to 0644, whatever umask made them, and leaves links.
tree="$TMP_DIR/tree"
(
  umask 077
  mkdir -p "$tree/App/Contents/MacOS" "$tree/App/Contents/Resources"
  printf 'x' > "$tree/App/Contents/MacOS/Ottto" && chmod 0700 "$tree/App/Contents/MacOS/Ottto"
  printf 'x' > "$tree/App/Contents/Resources/data.json"
  ln -s Resources "$tree/App/Contents/Current"
  printf 'x' > "$tree/tool" && chmod 0700 "$tree/tool"
)
ottto_release_normalize_modes "$tree/App" "$tree/tool"
[[ "$(mode_of "$tree/App")" == 755 && "$(mode_of "$tree/App/Contents")" == 755 &&
   "$(mode_of "$tree/App/Contents/Resources")" == 755 ]] || fail "normalized folders must be 0755"
[[ "$(mode_of "$tree/App/Contents/MacOS/Ottto")" == 755 && "$(mode_of "$tree/tool")" == 755 ]] ||
  fail "normalized executables must be 0755"
[[ "$(mode_of "$tree/App/Contents/Resources/data.json")" == 644 ]] || fail "normalized data files must be 0644"
[[ -L "$tree/App/Contents/Current" && "$(readlink "$tree/App/Contents/Current")" == Resources ]] ||
  fail "normalizing must leave links unchanged"
if ottto_release_normalize_modes "$tree/missing" 2>/dev/null; then fail "a missing path must be refused"; fi
if ottto_release_normalize_modes "$tree/App/Contents/Current" 2>/dev/null; then fail "a link path must be refused"; fi

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Skipping macOS release archive test on non-Darwin host."
  exit 0
fi

# A staged folder like the packager's: a synthetic executable plus synthetic
# notices, each with a harmless extended attribute, last modified at a known
# UTC instant.
stage="$TMP_DIR/stage"
mkdir "$stage"
tool="$stage/tool"
printf '#!/bin/sh\necho fixture\n' > "$tool"
chmod 0755 "$tool"
printf 'Fixture license\n' > "$stage/LICENSE"
printf 'Fixture notice\n' > "$stage/NOTICE"
chmod 0644 "$stage/LICENSE" "$stage/NOTICE"
for file in "$tool" "$stage/LICENSE" "$stage/NOTICE"; do
  xattr -w net.ottto.release-archive-test fixture "$file"
  TZ=UTC touch -t 202601010000 "$file"
done

# Archive from a parent whose local time zone is 14 hours ahead of UTC.
TZ=Pacific/Kiritimati bash -c '
  source "$1"
  ottto_release_zip "$2" "$3"
' archive "$ROOT/scripts/macos_release_archive.sh" "$stage" "$TMP_DIR/tool.zip"

# Read the raw ZIP central directory, not an extracted copy: extraction can add
# local metadata of its own.
python3 - "$TMP_DIR/tool.zip" "$stage" <<'PY' || fail "release zip must hold only the staged files"
import sys
import zipfile
from pathlib import Path

archive, stage = sys.argv[1], Path(sys.argv[2])
want_modes = {"LICENSE": 0o644, "NOTICE": 0o644, "tool": 0o755}
with zipfile.ZipFile(archive) as zf:
    entries = zf.infolist()
    names = sorted(entry.filename for entry in entries)
    if names != sorted(want_modes):
        sys.exit(f"unexpected zip members (AppleDouble, folder or extra entries): {names}")
    for entry in entries:
        if zf.read(entry) != (stage / entry.filename).read_bytes():
            sys.exit(f"zip member bytes differ from the staged file: {entry.filename}")
        mode = (entry.external_attr >> 16) & 0o7777
        if mode != want_modes[entry.filename]:
            sys.exit(f"zip member {entry.filename} has mode {oct(mode)}")
        # DOS timestamps are local time; the archive must record the UTC instant.
        if entry.date_time != (2026, 1, 1, 0, 0, 0):
            sys.exit(f"zip member {entry.filename} time is not UTC: {entry.date_time}")
PY

# The original file keeps its attribute: archiving never edits the input.
[[ "$(xattr -p net.ottto.release-archive-test "$tool")" == "fixture" ]] \
  || fail "archiving must not change the input file"

# [behaviour] End to end under the release runner's umask 077: stage a 0700
# executable the way the packager does, zip it, and check every member with
# the release gate's own ZIP reader and its rule for binary ZIPs (exactly the
# executable plus the license names; the executable a 0755 regular file).
# shellcheck source=scripts/macos_license_notices.sh
source "$ROOT/scripts/macos_license_notices.sh"
for role_exe in cli_zip:ottto service_zip:ottto-service; do
  role="${role_exe%%:*}" exe="${role_exe#*:}"
  (
    umask 077
    mkdir "$TMP_DIR/build-$role"
    printf '#!/bin/sh\nexit 0\n' > "$TMP_DIR/build-$role/$exe"
    chmod 0700 "$TMP_DIR/build-$role/$exe"
    ottto_stage_license_archive "$ROOT" "$TMP_DIR/build-$role/$exe" "$TMP_DIR/stage-$role"
    ottto_release_zip "$TMP_DIR/stage-$role" "$TMP_DIR/$role.zip"
  )
  python3 -I - "$ROOT" "$role" "$TMP_DIR/$role.zip" <<'PY' || fail "a umask 077 $role must pass the gate's binary ZIP mode rule"
import importlib.util
import stat
import sys

root, role, archive = sys.argv[1:4]
spec = importlib.util.spec_from_file_location("gate", f"{root}/scripts/macos_privacy_gate.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
members = gate.zip_members(open(archive, "rb").read())
exe = gate.ZIP_EXECUTABLES[role]
legal = set(gate.legal_names(archive=True))
names = {m[0] for m in members}
if names != {exe} | legal:
    sys.exit(f"{role}: members are not the executable plus the license names")
for name, mode, _stored, _content in members:
    if not stat.S_ISREG(mode):
        sys.exit(f"{role}: {name} is not a regular file")
    want = 0o755 if name == exe else 0o644
    if stat.S_IMODE(mode) != want:
        sys.exit(f"{role}: {name} has mode {oct(stat.S_IMODE(mode))}, want {oct(want)}")
PY
done

echo "macOS release archive tests passed"

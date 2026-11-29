#!/usr/bin/env bash
# Published ZIP archives carry file bytes and permissions only.

# ottto_release_normalize_modes <path>...
#
# Sets the exact modes shipped files must have, whatever umask built them: a
# build under umask 077 otherwise leaves executables at 0700 and folders at
# 0700, which ditto and cp -p then keep in the ZIPs and the app. Folders get
# 0755; a regular file with its owner execute bit set gets 0755, any other
# regular file 0644. Symbolic links are left alone (macOS ignores their mode).
ottto_release_normalize_modes() {
  local path
  for path in "$@"; do
    if [[ -L "$path" || ! -e "$path" ]]; then
      echo "Cannot set release modes on a missing path or a link: $(basename "$path")" >&2
      return 1
    fi
    find "$path" -type d -exec chmod 0755 {} + &&
      find "$path" -type f -perm -u+x -exec chmod 0755 {} + &&
      find "$path" -type f ! -perm -u+x -exec chmod 0644 {} + || return 1
  done
}

# ottto_release_zip <input> <output.zip>
#
# --norsrc --noextattr keep resource forks and extended attributes (such as
# com.apple.provenance, which ties a file to the Mac that built it) out of the
# archive, so it holds no AppleDouble "._" members. TZ=UTC makes the local-time
# DOS timestamps in the ZIP the same on every build host.
ottto_release_zip() {
  TZ=UTC ditto -c -k --norsrc --noextattr "$1" "$2"
}

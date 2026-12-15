#!/usr/bin/env python3
"""Check the Companion's Developer ID provisioning profile before it is shipped.

The release scripts authenticate the CMS before reading its property list.
Run with `python3 -I`. Diagnostics contain fixed strings only. A failed
`--decoded` check also prints one line of fixed reason codes, joined by `+`,
on standard output, for the release status line.

A profile that does not authorize the signed entitlements, or that does not
list the signing certificate, makes macOS refuse to launch the app. A launch
refused after a Sparkle update cannot update itself again, so every check
fails closed.
"""

import argparse
import ctypes
import datetime
import hashlib
import plistlib
import re
import sys

APP_ID_KEY = "com.apple.application-identifier"
TEAM_KEY = "com.apple.developer.team-identifier"
GROUPS_KEY = "keychain-access-groups"
MIN_VALID_DAYS = 365
HEX64 = re.compile(r"[0-9a-f]{64}\Z")


def verify_cms(data):
    """Return the authenticated payload of an Apple macOS provisioning profile."""
    pointer = ctypes.c_void_p
    size = ctypes.c_size_t
    status = ctypes.c_int32
    signer_status = ctypes.c_uint32
    sec = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
    cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")

    def bind(library, name, result, *args):
        function = getattr(library, name)
        function.restype = result
        function.argtypes = args
        return function

    create = bind(sec, "CMSDecoderCreate", status, ctypes.POINTER(pointer))
    update = bind(sec, "CMSDecoderUpdateMessage", status, pointer, ctypes.c_char_p, size)
    finish = bind(sec, "CMSDecoderFinalizeMessage", status, pointer)
    count = bind(sec, "CMSDecoderGetNumSigners", status, pointer, ctypes.POINTER(size))
    verify = bind(sec, "CMSDecoderCopySignerStatus", status, pointer, size, pointer, ctypes.c_ubyte,
                  ctypes.POINTER(signer_status), ctypes.POINTER(pointer), ctypes.POINTER(status))
    copy_content = bind(sec, "CMSDecoderCopyContent", status, pointer, ctypes.POINTER(pointer))
    create_policy = bind(sec, "SecPolicyCreateOSXProvisioningProfileSigning", pointer)
    release = bind(cf, "CFRelease", None, pointer)
    length = bind(cf, "CFDataGetLength", ctypes.c_long, pointer)
    byte_pointer = bind(cf, "CFDataGetBytePtr", pointer, pointer)

    decoder, content = pointer(), pointer()
    signers, signature, cert_status = size(), signer_status(), status()
    # This Security.framework policy requires an Apple chain and a macOS
    # provisioning-profile signer. CMSDecoder verifies the content signature.
    policy = create_policy()
    try:
        if not policy or create(ctypes.byref(decoder)) or not decoder or \
                update(decoder, data, len(data)) or finish(decoder) or \
                count(decoder, ctypes.byref(signers)) or signers.value != 1 or \
                verify(decoder, 0, policy, True, ctypes.byref(signature), None, ctypes.byref(cert_status)) or \
                signature.value != 1 or cert_status.value != 0 or \
                copy_content(decoder, ctypes.byref(content)) or not content or length(content) <= 0:
            return None
        return ctypes.string_at(byte_pointer(content), length(content))
    finally:
        for obj in (content, decoder, policy):
            if obj:
                release(obj)


def authenticated_payload():
    try:
        payload = verify_cms(sys.stdin.buffer.read())
    except (AttributeError, OSError):
        payload = None
    if not payload:
        print("Companion provisioning profile: Apple CMS signature verification failed", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(payload)
    return 0


def group_covered(group, patterns):
    """A requested keychain group is authorized by an exact entry or a trailing-* prefix."""
    for pattern in patterns:
        if not isinstance(pattern, str):
            continue
        if pattern == group or (pattern.endswith("*") and group.startswith(pattern[:-1])):
            return True
    return False


def check(profile, team, app_id, groups, leaf_sha256, now):
    """Returns the failed checks as (reason code, fixed message) pairs; empty when the profile is good."""
    if not isinstance(profile, dict):
        return [("not-a-dictionary", "the decoded profile is not a dictionary")]
    failures = []
    if profile.get("TeamIdentifier") != [team]:
        failures.append(("team", "TeamIdentifier is not exactly the release team"))
    prefixes = profile.get("ApplicationIdentifierPrefix")
    if not isinstance(prefixes, list) or team not in prefixes:
        failures.append(("app-id-prefix", "ApplicationIdentifierPrefix does not hold the release team"))
    platforms = profile.get("Platform")
    if not isinstance(platforms, list) or "OSX" not in platforms:
        failures.append(("not-macos", "the profile is not a macOS profile"))
    if profile.get("ProvisionsAllDevices") is not True:
        failures.append(("not-developer-id", "ProvisionsAllDevices is not true (not a Developer ID profile)"))
    if "ProvisionedDevices" in profile:
        failures.append(("lists-devices", "the profile lists devices (a development profile)"))
    entitlements = profile.get("Entitlements")
    if not isinstance(entitlements, dict):
        failures.append(("no-entitlements", "the profile has no Entitlements dictionary"))
        entitlements = {}
    if entitlements.get(APP_ID_KEY) != app_id:
        failures.append(("app-id", "the profile's application identifier is not the Companion App ID"))
    if entitlements.get(TEAM_KEY) != team:
        failures.append(("entitlement-team", "the profile's team identifier is not the release team"))
    patterns = entitlements.get(GROUPS_KEY)
    if not isinstance(patterns, list):
        patterns = []
    for group in groups:
        if not group_covered(group, patterns):
            failures.append(("keychain-group", "a requested keychain access group is not authorized by the profile"))
            break
    expires = profile.get("ExpirationDate")
    if not isinstance(expires, datetime.datetime):
        failures.append(("no-expiry", "the profile has no ExpirationDate"))
    else:
        if expires.tzinfo is not None:
            expires = expires.astimezone(datetime.timezone.utc).replace(tzinfo=None)
        if expires - now <= datetime.timedelta(days=MIN_VALID_DAYS):
            failures.append(("expires-soon", "the profile expires within %d days; regenerate it" % MIN_VALID_DAYS))
    certificates = profile.get("DeveloperCertificates")
    if not isinstance(certificates, list) or not certificates or \
            not all(isinstance(item, bytes) and item for item in certificates):
        failures.append(("no-certificates", "the profile lists no developer certificates"))
    elif leaf_sha256 is not None and \
            not any(hashlib.sha256(item).hexdigest() == leaf_sha256 for item in certificates):
        failures.append(("certificate-not-listed",
                         "the signing certificate is not listed in the profile; "
                         "regenerate the profile with the current Developer ID Application certificate"))
    return failures


def parse_now(value):
    if value is None:
        return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    parsed = datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    return parsed


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv == ["--verify-cms"]:
        return authenticated_payload()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--decoded", required=True, help="the authenticated CMS property list")
    parser.add_argument("--team", required=True)
    parser.add_argument("--app-id", required=True)
    parser.add_argument("--keychain-group", action="append", default=[])
    parser.add_argument("--leaf-sha256", help="SHA-256 of the signing leaf certificate (DER)")
    parser.add_argument("--now", help="UTC time as YYYY-MM-DDTHH:MM:SSZ (tests)")
    args = parser.parse_args(argv)
    leaf = args.leaf_sha256.lower() if args.leaf_sha256 is not None else None
    if leaf is not None and not HEX64.match(leaf):
        print("Companion provisioning profile: --leaf-sha256 must be 64 hex digits", file=sys.stderr)
        return 2
    try:
        now = parse_now(args.now)
    except ValueError:
        print("Companion provisioning profile: --now must be YYYY-MM-DDTHH:MM:SSZ", file=sys.stderr)
        return 2
    try:
        with open(args.decoded, "rb") as handle:
            profile = plistlib.load(handle)
    except Exception:
        print("Companion provisioning profile: the decoded profile is not a property list", file=sys.stderr)
        print("not-a-property-list")
        return 1
    failures = check(profile, args.team, args.app_id, args.keychain_group, leaf, now)
    for _, message in failures:
        print("Companion provisioning profile: " + message, file=sys.stderr)
    if failures:
        print("+".join(code for code, _ in failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

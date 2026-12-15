#!/usr/bin/env python3
"""Record Cargo test coverage and check the split against the full Mac suite."""

from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import libtest_log

RUNNING = re.compile(r"^\s*Running (?:unittests )?(\S+) \(([^\r\n]+)\)$")
DOC_TESTS = re.compile(r"^\s*Doc-tests (\S+)$")
RESULT = re.compile(r"^test (.+?) \.\.\. (ok|FAILED|ignored)(?:,.*)?$")
MANIFEST = Path(__file__).with_name("ci_macos_runtime_tests.txt")
CONNECTORS = ["--manifest-path", "crates/Cargo.toml", "--workspace"]


class CoverageError(ValueError):
    pass


def test_target(line: str) -> str | None:
    if match := RUNNING.match(line):
        source, executable = match.groups()
        # Drop the build-directory path and Cargo's platform-specific hash.
        binary = re.sub(r"-[a-f0-9]+$", "", Path(executable).name)
        return f"{binary} {source}"
    if match := DOC_TESTS.match(line):
        return f"doc {match[1]}"
    return None


def test_ids(lines, workspace: str, *, listing: bool) -> tuple[set[str], set[str]]:
    """Read one Cargo stream. IDs include workspace, target and the libtest name."""
    executed, ignored = set(), set()
    target = None
    counts: Counter[str] = Counter()
    summary = None
    failure_output = False

    def finish_target():
        if not target or listing:
            return
        if summary is None:
            raise CoverageError(f"{target}: no libtest summary")
        seen = (counts["ok"], counts["FAILED"], counts["ignored"], 0)
        if seen != summary:
            raise CoverageError(f"{target}: test IDs counted {seen}, libtest reported {summary}")

    for raw in lines:
        line = libtest_log.clean(raw)
        if marker := test_target(line):
            finish_target()
            target = marker
            counts.clear()
            summary = None
            failure_output = False
        elif target and listing and line.endswith(": test"):
            test_id = f"{workspace}/{target}\t{line[:-6]}"
            if test_id in executed:
                raise CoverageError(f"duplicate listed ID: {test_id}")
            executed.add(test_id)
        elif target and not listing:
            if match := libtest_log.SUMMARY.match(line):
                # A failed parent test can print a child summary. The target's
                # own summary comes last, after its captured output.
                summary = tuple(map(int, match.groups()[:4]))
            elif line == "failures:":
                failure_output = True
            elif summary is None and not failure_output and (match := RESULT.fullmatch(line)):
                name, status = match.groups()
                test_id = f"{workspace}/{target}\t{name}"
                if test_id in executed or test_id in ignored:
                    raise CoverageError(f"duplicate executed ID: {test_id}")
                (ignored if status == "ignored" else executed).add(test_id)
                counts[status] += 1
    finish_target()
    return executed, ignored


def inventory(cargo: str, scope: list[str], workspace: str) -> tuple[set[str], set[str]]:
    """Capture the unfiltered catalog and its deliberately ignored IDs."""
    def listed(options: list[str]) -> set[str]:
        command = [cargo, "test", *scope, "--locked", "--color", "never", "--", "--list", "--format", "terse", *options]
        proc = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
        if proc.returncode:
            print(proc.stdout, file=sys.stderr)
            raise CoverageError(f"{workspace}: Cargo test discovery failed ({proc.returncode})")
        ids, _ = test_ids(proc.stdout.splitlines(), workspace, listing=True)
        return ids

    discovered, ignored = listed([]), listed(["--ignored"])
    if not discovered or not ignored <= discovered:
        raise CoverageError(f"{workspace}: incomplete Cargo test discovery")
    return discovered - ignored, ignored


def mac_selection(discovered: set[str], manifest: Path = MANIFEST) -> set[str]:
    """Resolve exact names and explicit module prefixes against Cargo's catalog."""
    selectors = [
        rule for line in manifest.read_text(encoding="utf-8").splitlines()
        if (rule := line.partition("#")[0].strip())
    ]
    if not selectors or len(selectors) != len(set(selectors)):
        raise CoverageError("empty or duplicate macOS test selection")
    selected = set()
    for selector in selectors:
        # Only runtime binary names can be passed to Cargo's --tests filter.
        prefix = selector.endswith("::*")
        matches = {
            test_id for test_id in discovered if not test_id.startswith("runtime/doc ")
            and (test_id.split("\t", 1)[1].startswith(selector[:-1]) if prefix
                 else test_id.split("\t", 1)[1] == selector)
        }
        if not matches:
            raise CoverageError(f"macOS selector matches no tests: {selector}")
        selected |= matches
    return selected


def compare_sets(label: str, expected: set[str], actual: set[str]) -> None:
    if expected != actual:
        details = [f"{kind} {test_id}" for kind, diff in
                   (("missing", expected - actual), ("extra", actual - expected)) for test_id in sorted(diff)]
        raise CoverageError(f"{label}: {len(details)} mismatched IDs\n" + "\n".join(details[:50]))


def write_receipt(path: Path, executed: set[str], mac_catalog: set[str] | None = None) -> None:
    if not executed and mac_catalog is None:
        raise CoverageError(f"no executed test IDs for {path.name}")
    payload = {"sha": os.environ["GITHUB_SHA"], "executed": sorted(executed)}
    if mac_catalog is not None:
        payload["mac_catalog"] = sorted(mac_catalog)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload) + "\n", encoding="utf-8")


def read_receipts(folder: Path, sha: str, *, selected: bool) -> tuple[set[str], set[str]]:
    def ids(payload, key, workspace):
        values = payload[key]
        if (not isinstance(values, list) or any(
                not isinstance(value, str) or not value.startswith(f"{workspace}/") or "\t" not in value
                for value in values
        ) or len(set(values)) != len(values)):
            raise CoverageError(f"{folder}: malformed {key} IDs")
        return set(values)

    executed, catalog = set(), set()
    for workspace in ("runtime", "connectors"):
        receipt = json.loads((folder / f"{workspace}.json").read_text(encoding="utf-8"))
        if receipt["sha"] != sha:
            raise CoverageError(f"{folder}: {workspace} receipt is from a different SHA")
        lane_ids = ids(receipt, "executed", workspace)
        if (not selected or workspace == "runtime") and not lane_ids:
            raise CoverageError(f"{folder}: no {workspace} execution evidence")
        executed |= lane_ids
        if selected:
            lane_catalog = ids(receipt, "mac_catalog", workspace)
            if not lane_catalog:
                raise CoverageError(f"{folder}: missing {workspace} inventory")
            catalog |= lane_catalog
    return executed, catalog


def verify(selected: Path, linux: Path, sha: str, full: Path | None = None) -> None:
    mac_run, mac_catalog = read_receipts(selected, sha, selected=True)
    linux_run, _ = read_receipts(linux, sha, selected=False)
    if full is not None:
        mac_full, _ = read_receipts(full, sha, selected=False)
        compare_sets("full Mac execution vs Mac discovery", mac_catalog, mac_full)
    linux_only = linux_run - mac_catalog
    mac_only = mac_catalog - linux_run
    # Linux-only IDs are determined by the independent Mac catalog (and full
    # Mac execution in comparison mode). Mac-only IDs must actually run on Mac.
    for label, ids in (("Linux-only", linux_only), ("macOS-only", mac_only)):
        print(f"{label} runnable IDs ({len(ids)}):")
        for test_id in sorted(ids):
            print(f"  {test_id}")
    compare_sets("native Mac plus Ubuntu coverage", mac_catalog, mac_run | (linux_run - linux_only))
    print(f"Rust coverage verified: {len(mac_catalog)} Mac, {len(mac_run)} Mac-selected, {len(linux_run)} Ubuntu IDs")


def require_children(mode: str, macos: str, ubuntu: str, baseline: str) -> None:
    expected = ("success", "success" if mode != "full" else "skipped",
                "success" if mode == "compare" else "skipped")
    for label, actual, wanted in zip(("macOS", "Ubuntu", "full Mac baseline"), (macos, ubuntu, baseline), expected):
        if actual != wanted:
            raise CoverageError(f"{label}: required result {wanted}, got {actual or 'missing'}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    children = commands.add_parser("children")
    children.add_argument("mode", choices=("full", "split", "compare"))
    children.add_argument("macos")
    children.add_argument("ubuntu")
    children.add_argument("baseline")
    connector = commands.add_parser("connectors")
    connector.add_argument("--receipt", type=Path, required=True)
    connector_input = connector.add_mutually_exclusive_group(required=True)
    connector_input.add_argument("--list-only", action="store_true")
    connector_input.add_argument("--log", type=Path)
    verify_command = commands.add_parser("verify")
    verify_command.add_argument("--sha", required=True)
    verify_command.add_argument("--mac", type=Path, required=True)
    verify_command.add_argument("--ubuntu", type=Path, required=True)
    verify_command.add_argument("--full-mac", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "verify":
            verify(args.mac, args.ubuntu, args.sha, args.full_mac)
        elif args.command == "children":
            require_children(args.mode, args.macos, args.ubuntu, args.baseline)
        elif args.list_only:
            runnable, _ = inventory(os.environ.get("CARGO", "cargo"), CONNECTORS, "connectors")
            write_receipt(args.receipt, set(), runnable)
        else:
            with args.log.open(encoding="utf-8", errors="replace") as stream:
                executed, _ = test_ids(stream, "connectors", listing=False)
            write_receipt(args.receipt, executed)
    except (CoverageError, OSError, KeyError, TypeError) as error:
        print(f"ci_rust_coverage: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

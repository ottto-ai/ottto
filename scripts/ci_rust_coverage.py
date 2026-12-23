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
import tomllib

import libtest_log
import rust_source_tree as rust

RUNNING = re.compile(r"^\s*Running (?:unittests )?(\S+) \(([^\r\n]+)\)$")
DOC_TESTS = re.compile(r"^\s*Doc-tests (\S+)$")
RESULT = re.compile(r"^test (.+?) \.\.\. (ok|FAILED|ignored)(?:,.*)?$")
LOG_RESULT = re.compile(r"^(ok|failed|ignored)(?:[ :].*)? (\S+)$")
MANIFEST = Path(__file__).with_name("ci_macos_runtime_tests.txt")
EXCLUSIONS = Path(__file__).with_name("ci_macos_runtime_exclusions.txt")
CONNECTORS = ["--manifest-path", "crates/Cargo.toml", "--workspace"]
# These test functions also run as subprocess fixtures with inherited stdout.
# Only repeated successes within one invocation of their owning target count once.
SUBPROCESS_FIXTURES = {
    "runtime/ottto_core src/lib.rs\tclaude_config_slots::tests::multiprocess_settings_child",
    "runtime/ottto_service src/lib.rs\tagent_status::tests::claude_collection_attempt_lock_child",
}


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


def binary_log_config(directory: Path, binaries: dict[str, list[str]]) -> list[str]:
    """Have Cargo's runner give each workspace test binary its own libtest log."""
    directory.mkdir()
    (directory / "binaries.json").write_text(json.dumps(sorted(binaries)), encoding="utf-8")
    runner = [sys.executable, str(Path(__file__).resolve()), "log-test-binary", str(directory)]
    return ["--config", "target.'cfg(all())'.runner=" + json.dumps(runner, ensure_ascii=False)]


def exec_test_binary(directory: Path, executable: str, args: list[str]) -> None:
    binary = Path(executable).name
    if binary in json.loads((directory / "binaries.json").read_text(encoding="utf-8")):
        path = directory / f"{binary}.log"
        # libtest truncates --logfile on startup. Reserve it so a second
        # invocation cannot overwrite the first execution's evidence.
        with path.open("x"):
            pass
        args = [*args, "--logfile", str(path)]
    # Rustdoc may invoke a runner for an executable outside the workspace list.
    os.execv(executable, [executable, *args])


def test_ids(lines, workspace: str, *, listing: bool, binary_logs: Path | None = None) -> tuple[set[str], set[str]]:
    """Read target-scoped IDs from libtest logs, or from Cargo's console stream."""
    executed, ignored = set(), set()
    target = None
    binary = None
    counts: Counter[str] = Counter()
    successful = set()
    consumed_logs = set()
    summary = None
    failure_output = False

    def record(name, status, *, console=False):
        test_id = f"{workspace}/{target}\t{name}"
        if console and status == "ok" and test_id in SUBPROCESS_FIXTURES and test_id in successful:
            return
        if test_id in executed or test_id in ignored:
            raise CoverageError(f"duplicate executed ID: {test_id}")
        (ignored if status == "ignored" else executed).add(test_id)
        if console and status == "ok" and test_id in SUBPROCESS_FIXTURES:
            successful.add(test_id)
        counts[status] += 1

    def finish_target():
        if not target or listing:
            return
        if summary is None:
            raise CoverageError(f"{target}: no libtest summary")
        if binary_logs is not None and binary is not None:
            path = binary_logs / f"{binary}.log"
            if path in consumed_logs:
                raise CoverageError(f"duplicate test binary: {target}")
            consumed_logs.add(path)
            for line in path.read_text(encoding="utf-8").splitlines():
                match = LOG_RESULT.fullmatch(line)
                if not match:
                    raise CoverageError(f"{target}: unrecognized libtest result: {line[:120]}")
                status, name = match.groups()
                record(name, "FAILED" if status == "failed" else status)
        seen = (counts["ok"], counts["FAILED"], counts["ignored"], 0)
        if seen != summary:
            raise CoverageError(f"{target}: test IDs counted {seen}, libtest reported {summary}")

    for raw in lines:
        line = libtest_log.clean(raw)
        if marker := test_target(line):
            finish_target()
            target = marker
            running = RUNNING.match(line)
            binary = Path(running[2]).name if running else None
            counts.clear()
            successful.clear()
            summary = None
            failure_output = False
        elif target and listing and line.endswith(": test"):
            test_id = f"{workspace}/{target}\t{line[:-6]}"
            if test_id in executed:
                raise CoverageError(f"duplicate listed ID: {test_id}")
            executed.add(test_id)
        elif target and not listing:
            if match := libtest_log.SUMMARY.match(line):
                # Child processes can print summaries while this harness is
                # still running. Only the last summary belongs to this target.
                summary = tuple(map(int, match.groups()[:4]))
            elif line == "failures:":
                failure_output = True
            elif (binary_logs is None or binary is None) and not failure_output and (match := RESULT.fullmatch(line)):
                record(*match.groups(), console=True)
    finish_target()
    if binary_logs is not None and consumed_logs != set(binary_logs.glob("*.log")):
        raise CoverageError(f"{workspace}: libtest logs without matching Cargo targets")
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


def read_selectors(manifest: Path) -> list[str]:
    selectors = [
        rule for line in manifest.read_text(encoding="utf-8").splitlines()
        if (rule := line.partition("#")[0].strip())
    ]
    if not selectors or len(selectors) != len(set(selectors)):
        raise CoverageError("empty or duplicate macOS test selection")
    return selectors


def matches_selector(name: str, rule: str) -> bool:
    return name.startswith(rule[:-1]) if rule.endswith("::*") else name == rule


def mac_selection(discovered: set[str], manifest: Path = MANIFEST) -> set[str]:
    """Resolve exact names and explicit module prefixes against Cargo's catalog."""
    selectors = read_selectors(manifest)
    selected = set()
    for selector in selectors:
        # Only runtime binary names can be passed to Cargo's --tests filter.
        matches = {
            test_id for test_id in discovered if not test_id.startswith("runtime/doc ")
            and matches_selector(test_id.split("\t", 1)[1], selector)
        }
        if not matches:
            raise CoverageError(f"macOS selector matches no tests: {selector}")
        selected |= matches
    return selected


def rust_functions(items: list[rust.Item], module: tuple[str, ...] = (), attrs: tuple[str, ...] = ()):
    """Functions with their module path and the attributes of every enclosing module in the file."""
    inner = tuple(item.name.replace("#!", "#", 1) for item in items if item.kind == "inner-attr")
    for item in items:
        if item.kind == "fn":
            yield module, item, (*attrs, *inner)
        elif item.kind == "mod" and item.members is not None:
            yield from rust_functions(item.members, (*module, item.name), (*attrs, *inner, *item.attrs))


CFG_TOKEN = re.compile(r'\s*(?:([A-Za-z_][A-Za-z0-9_]*)|("(?:[^"\\]|\\.)*")|([(),=]))')


def cfg_keeps(attr: str, os_name: str) -> bool | None:
    """Whether one attribute keeps an item when compiling for os_name.

    None when the answer depends on something besides the OS (a feature, say)
    or the predicate is not understood."""
    found = re.fullmatch(r"#\[\s*cfg\s*\((.*)\)\s*\]", attr, re.DOTALL)
    if not found:
        return True
    tokens, position, text = [], 0, found[1]
    while position < len(text.rstrip()):
        token = CFG_TOKEN.match(text, position)
        if not token:
            return None
        tokens.append(token.group(token.lastindex))
        position = token.end()

    def predicate(index: int) -> tuple[bool | None, int]:
        word = tokens[index] if index < len(tokens) else ""
        following = tokens[index + 1] if index + 1 < len(tokens) else ""
        if word in ("all", "any", "not") and following == "(":
            values, index = [], index + 2
            while tokens[index] != ")":
                value, index = predicate(index)
                values.append(value)
                if tokens[index] == ",":
                    index += 1
            if word == "not":
                if len(values) != 1:
                    raise IndexError
                return (None if values[0] is None else not values[0]), index + 1
            decisive = word == "any"
            if decisive in values:
                return decisive, index + 1
            return (None if None in values else not decisive), index + 1
        if following == "=":
            value = tokens[index + 2].strip('"')
            if word == "target_os":
                return value == os_name, index + 3
            if word == "target_family":
                return {"unix": True, "windows": False, "wasm": False}.get(value), index + 3
            return None, index + 3
        return {"unix": True, "windows": False, "test": True}.get(word), index + 1

    try:
        value, end = predicate(0)
    except (IndexError, TypeError):
        return None
    return value if end == len(tokens) else None


def cfg_presence(attrs, os_name: str) -> bool | None:
    values = [cfg_keeps(attr, os_name) for attr in attrs]
    return False if False in values else None if None in values else True


def mac_only(attrs) -> bool:
    """The item may compile for macOS while Linux certainly or possibly drops it."""
    mac, linux = cfg_presence(attrs, "macos"), cfg_presence(attrs, "linux")
    return mac is not False and linux is not True and mac != linux


def fn_body(lexed: rust.Lexed, item: rust.Item) -> list[int]:
    """Code tokens strictly inside the function body, without its outer cfg."""
    last = item.last_token
    while lexed.tokens[last].kind in ("ws", "comment"):
        last -= 1
    if not lexed.is_punct(last, "}"):
        return []
    return [
        index for index in range(lexed.opener[last] + 1, last)
        if lexed.tokens[index].kind not in ("ws", "comment", "doc", "idoc")
    ]


def has_platform_branch(lexed: rust.Lexed, body: list[int]) -> bool:
    for position, index in enumerate(body[:-1]):
        if not (lexed.is_ident(index, "cfg") or lexed.is_ident(index, "cfg_attr")):
            continue
        opening = body[position + 1]
        if lexed.is_punct(opening, "!"):
            opening = lexed.next_code(opening + 1)
        elif position == 0 or not lexed.is_punct(body[position - 1], "["):
            continue
        if lexed.is_punct(opening, "(") and any(
            lexed.is_ident(token, "target_os") for token in range(opening + 1, lexed.match[opening])
        ):
            return True
    return False


def platform_tests(lexed: rust.Lexed):
    """Test bodies with a target_os predicate or a bare call to a same-file helper with one."""
    functions = list(rust_functions(lexed.items))
    tests = [(module, item) for module, item, _ in functions if any(map(rust.is_test_attr, item.attrs))]
    if not tests:
        return
    helpers = {
        item.name for _, item, _ in functions
        if not any(map(rust.is_test_attr, item.attrs)) and has_platform_branch(lexed, fn_body(lexed, item))
    }
    for module, test in tests:
        body = fn_body(lexed, test)
        if has_platform_branch(lexed, body):
            yield (*module, test.name), lexed.line(test.lead), "body"
            continue
        called = {
            lexed.tok(token) for pos, token in enumerate(body[:-1])
            if lexed.is_ident(token) and lexed.tok(token) in helpers
            and lexed.is_punct(body[pos + 1], "(")
            and (pos == 0 or lexed.tok(body[pos - 1]) not in (".", ":"))
        }
        if called:
            yield (*module, test.name), lexed.line(test.lead), f"helper {', '.join(sorted(called))}"


def read_exclusions(path: Path) -> set[str]:
    exclusions = set()
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        entry, separator, reason = line.partition("#")
        key = entry.strip()
        if key:
            if not separator or not reason.strip() or key in exclusions:
                raise CoverageError(f"{path.name}:{line_no}: exclusion needs a unique test and a reason")
            exclusions.add(key)
    return exclusions


def guard_macos_selection(root: Path, manifest: Path = MANIFEST, exclusions: Path = EXCLUSIONS) -> None:
    """Require coverage before Cargo builds, using source module paths and the runtime selectors."""
    selectors = read_selectors(manifest)
    excluded = read_exclusions(exclusions)
    source = rust.DirSource(root)
    runtime_crates = set(tomllib.loads(source.read("Cargo.toml"))["workspace"]["members"])
    trees = {}
    checked = set()
    problems = []
    for path in source.files():
        if not (path.startswith("crates/") and path.endswith(".rs")):
            continue
        text = source.read(path)
        crate = rust.crate_dir(path, source)
        if crate and crate not in trees:
            trees[crate] = rust.crate_tree(source, crate)
        contexts = trees[crate].contexts.get(path, []) if crate else []
        chained = any("target_os" in attr for context in contexts for attr in context.chain)
        if "target_os" not in text and not chained:
            continue
        lexed = source.lexed(path)
        tests = list(platform_tests(lexed))
        gated = [
            (module, item, attrs) for module, item, attrs in rust_functions(lexed.items)
            if any(map(rust.is_test_attr, item.attrs)) and not any(a.startswith("#[ignore") for a in item.attrs)
        ]
        if not tests and not gated:
            continue
        if not contexts:
            problems.append(f"{path}: cannot resolve platform-sensitive tests to a Cargo target")
        for context in contexts:
            # Tests that only compile for macOS never run on Ubuntu, so the
            # split needs them selected; an exclusion cannot cover them.
            for module, item, attrs in gated:
                if not mac_only((*context.chain, *attrs, *item.attrs)):
                    continue
                name = "::".join((*context.module[1:], *module, item.name))
                if crate in runtime_crates and any(matches_selector(name, rule) for rule in selectors):
                    continue
                fix = (f"add it to scripts/{MANIFEST.name}" if crate in runtime_crates
                       else "make it portable (the queue runs connector tests only on Ubuntu)")
                problems.append(f"{path}:{lexed.line(item.lead)}: {name} (macOS-only cfg) must run on Mac: {fix}")
        for module, line, cause in tests:
            for context in contexts:
                name = "::".join((*context.module[1:], *module))
                key = f"{path}:{name}"
                checked.add(key)
                selected = crate in runtime_crates and any(matches_selector(name, rule) for rule in selectors)
                if not selected and key not in excluded:
                    problems.append(
                        f"{path}:{line}: {name} ({cause}) needs Mac execution ({MANIFEST.name}) "
                        f"or a reviewed exclusion ({EXCLUSIONS.name})"
                    )
    problems.extend(f"stale macOS exclusion: {key}" for key in sorted(excluded - checked))
    if problems:
        raise CoverageError("\n".join(dict.fromkeys(problems)))
    print(f"Mac platform selection checked {len(checked)} tests ({len(excluded)} reviewed exclusions)")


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


def verify(selected: Path | None, linux: Path, sha: str, full: Path | None = None) -> None:
    linux_run, _ = read_receipts(linux, sha, selected=False)
    if selected is None:
        # A queue entry with no macOS code: mac-main.yml compares the two
        # platforms after the merge.
        if full is not None:
            raise CoverageError("a full Mac receipt needs the selected Mac receipt")
        print(f"Rust coverage verified on Ubuntu only: {len(linux_run)} IDs")
        return
    mac_run, mac_catalog = read_receipts(selected, sha, selected=True)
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
    try:
        compare_sets("native Mac plus Ubuntu coverage", mac_catalog, mac_run | (linux_run - linux_only))
    except CoverageError as error:
        raise CoverageError(
            f"{error}\nA missing ID ran on neither job: select it in scripts/{MANIFEST.name}, or make it "
            "portable. 'python3 scripts/ci_rust_coverage.py check-macos-selection' finds such tests on Linux."
        ) from None
    print(f"Rust coverage verified: {len(mac_catalog)} Mac, {len(mac_run)} Mac-selected, {len(linux_run)} Ubuntu IDs")


def require_children(mode: str, macos: str, ubuntu: str, baseline: str) -> None:
    expected = ("success" if mode != "linux" else "skipped", "success" if mode != "full" else "skipped",
                "success" if mode == "compare" else "skipped")
    for label, actual, wanted in zip(("macOS", "Ubuntu", "full Mac baseline"), (macos, ubuntu, baseline), expected):
        if actual != wanted:
            raise CoverageError(f"{label}: required result {wanted}, got {actual or 'missing'}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check-macos-selection")
    runner = commands.add_parser("log-test-binary")
    runner.add_argument("directory", type=Path)
    runner.add_argument("executable")
    runner.add_argument("test_args", nargs=argparse.REMAINDER)
    children = commands.add_parser("children")
    children.add_argument("mode", choices=("full", "split", "linux", "compare"))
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
    verify_command.add_argument("--mac", type=Path)
    verify_command.add_argument("--ubuntu", type=Path, required=True)
    verify_command.add_argument("--full-mac", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "verify":
            verify(args.mac, args.ubuntu, args.sha, args.full_mac)
        elif args.command == "log-test-binary":
            exec_test_binary(args.directory, args.executable, args.test_args)
        elif args.command == "check-macos-selection":
            guard_macos_selection(Path.cwd())
        elif args.command == "children":
            require_children(args.mode, args.macos, args.ubuntu, args.baseline)
        elif args.list_only:
            runnable, _ = inventory(os.environ.get("CARGO", "cargo"), CONNECTORS, "connectors")
            write_receipt(args.receipt, set(), runnable)
        else:
            with args.log.open(encoding="utf-8", errors="replace") as stream:
                executed, _ = test_ids(stream, "connectors", listing=False)
            write_receipt(args.receipt, executed)
    except (CoverageError, OSError, KeyError, TypeError, rust.SourceError, tomllib.TOMLDecodeError) as error:
        print(f"ci_rust_coverage: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

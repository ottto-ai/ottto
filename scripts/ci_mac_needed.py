#!/usr/bin/env python3
"""Decide whether a merge-queue commit needs the macOS job before it merges.

A change that touches no macOS code merges on the Linux checks; the macOS job
then runs on `main` after the merge (.github/workflows/mac-main.yml). The Mac is
needed first when the diff from --base to --head

- touches a path in scripts/ci_macos_paths.txt, or
- changes, on either side of the diff, a Rust function or item that is compiled
  only for macOS, branches on the target OS, names an Apple facility or folder,
  depends on heap layout, or is a test in scripts/ci_macos_runtime_tests.txt, or
- changes a declaration in a file whose type sizes are asserted only on macOS.

Prints every reason, then `needed=true` or `needed=false` (also appended to
$GITHUB_OUTPUT when set). Any error exits 1 without an answer. The workflow
skips the Mac only on a successful, explicit `needed=false`.
"""

from __future__ import annotations

import argparse
from fnmatch import fnmatchcase
import os
from pathlib import Path
import re
import sys

import ci_rust_coverage as coverage
import mac_batch

HERE = Path(__file__).resolve().parent
PATHS = HERE / "ci_macos_paths.txt"
SHA = re.compile(r"[0-9a-f]{40}")
NATIVE = re.compile(
    r"target_os|target_vendor|launchctl|launchd|LaunchAgent|LaunchDaemon|\bxpc|"
    r"keychain|/usr/bin/security\b|codesign|fsevent|\bnotify::|IOKit|proc_pid|\bmach_|\bobjc|"
    r"getxattr|setxattr|F_FULLFSYNC|NSWorkspace|/opt/homebrew|/usr/libexec|/System/|Library/|"
    r"\"/?Applications\b|\.app/",
    re.IGNORECASE,
)
# A size assertion compiled only for macOS: any declaration in the file can break it.
MAC_SIZE = re.compile(r"target_os[^\n]*\n(?:[^\n]*\n){0,3}?[^\n]*size_of")
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class DecisionError(Exception):
    pass


def read_patterns(path: Path = PATHS) -> tuple[list[str], list[str]]:
    lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines()]
    rules = [line for line in lines if line and not line.startswith("#")]
    wanted = [rule for rule in rules if not rule.startswith("!")]
    if not wanted:
        raise DecisionError(f"{path.name}: no patterns")
    return wanted, [rule[1:] for rule in rules if rule.startswith("!")]


def listed(path: str, patterns: tuple[list[str], list[str]]) -> str | None:
    wanted, dropped = patterns
    if any(fnmatchcase(path, rule) for rule in dropped):
        return None
    return next((rule for rule in wanted if fnmatchcase(path, rule)), None)


def changed_lines(diff: str) -> tuple[dict[str, set[int]], dict[str, set[int]]]:
    """Changed line numbers per path, on the old side and on the new side."""
    old: dict[str, set[int]] = {}
    new: dict[str, set[int]] = {}
    paths: list[str | None] = [None, None]
    left = [0, 0]  # lines of the current hunk still to read, so content never looks like a header
    for line in diff.splitlines():
        if left[0] or left[1]:
            if line.startswith("-"):
                left[0] -= 1
            elif line.startswith("+"):
                left[1] -= 1
            continue
        if line.startswith("--- "):
            # git ends a name that contains a space with a tab.
            paths = [line[6:].rstrip("\t") if line.startswith("--- a/") else None, None]
        elif line.startswith("+++ "):
            paths[1] = line[6:].rstrip("\t") if line.startswith("+++ b/") else None
        elif match := HUNK.match(line):
            counts = [int(match[index]) if match[index] is not None else 1 for index in (2, 4)]
            for side, path, start, count in ((old, paths[0], int(match[1]), counts[0]),
                                             (new, paths[1], int(match[3]), counts[1])):
                if path and count:
                    side.setdefault(path, set()).update(range(start, start + count))
            left = counts
    return old, new


def rust_reasons(text: str, lines: set[int], selected: set[str], modules: set[str]) -> list[str]:
    items = mac_batch.rust_items(text)
    source = text.split("\n")
    sized = MAC_SIZE.search(text)
    found = []
    for line in sorted(lines):
        chain = mac_batch.enclosing(items, line)
        found += [f"mod {item.name} is in the macOS test selection"
                  for item in chain if item.kind == "mod" and item.name in modules]
        function = next((item for item in chain if item.kind == "fn"), None)
        if function is None:
            # A declaration, import, field or attribute: read its neighbours too.
            near = "\n".join(source[max(0, line - 4):line + 3])
            where = f"line {line}"
            if sized:
                found.append(f"{where} is a declaration in a file with macOS-only size assertions")
        else:
            near = f"{function.attrs}\n{function.body}"
            where = f"fn {function.name}"
            if function.name in selected:
                found.append(f"{where} is in the macOS test selection")
        near += "".join(f"\n{item.attrs}" for item in chain)
        if match := NATIVE.search(near):
            found.append(f"{where} mentions {match[0]}")
    return list(dict.fromkeys(found))


def reasons(runner: mac_batch.Runner, base: str, head: str, patterns=None) -> list[str]:
    # Not merge-base: a queue commit sits on its base, and every difference counts.
    names = [name for name in runner.git(
        "diff", "--name-only", "-z", "--no-renames", base, head).stdout.split("\0") if name]
    if not names:
        raise DecisionError("empty diff")
    patterns = patterns or read_patterns()
    found = [f"{name} (listed: {rule})" for name in names if (rule := listed(name, patterns))]
    diff = runner.git("-c", "core.quotePath=false", "diff", "-U0", "--no-color", "--no-ext-diff",
                      "--no-renames", "--src-prefix=a/", "--dst-prefix=b/", base, head, "--", "*.rs").stdout
    # `path::test` selects a test by name, `path::module::*` a whole test module.
    rules = [rule.split("::") for rule in coverage.read_selectors(coverage.MANIFEST)]
    selected = {rule[-1] for rule in rules if rule[-1] != "*"}
    # A plain `tests` module is named by its parent.
    modules = {rule[-3] if rule[-2] == "tests" else rule[-2] for rule in rules if rule[-1] == "*"}
    rust = {name for name in names if name.endswith(".rs")}
    sides = changed_lines(diff)
    # Binary by content or attribute, a mode change, an empty file: nothing to read.
    found += [f"{name}: changed without readable lines" for name in sorted(rust - set(sides[0]) - set(sides[1]))]
    for commit, lines in zip((base, head), sides):
        if unknown := set(lines) - rust:
            raise DecisionError(f"unreadable diff for {sorted(unknown)[0]}")
        for name in sorted(lines):
            text = mac_batch.file_at(runner, commit, name)
            if text is None:
                raise DecisionError(f"cannot read {name} at {commit[:10]}")
            if modules & set(Path(name).with_suffix("").parts):
                found.append(f"{name}: a test module in the macOS test selection")
            found += [f"{name}: {why}" for why in rust_reasons(text, lines[name], selected, modules)]
        change = mac_batch.Change(set(lines), lines, commit, base)
        found += [f"{item.path}:{item.line}: {item.what}" for item in mac_batch.detect_change(runner, change).findings]
    return list(dict.fromkeys(found))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--repo-dir", default=".")
    args = parser.parse_args(argv)
    try:
        if not (SHA.fullmatch(args.base) and SHA.fullmatch(args.head)):
            raise DecisionError("base and head must be full commit SHAs")
        found = reasons(mac_batch.Runner(args.repo_dir), args.base, args.head)
    except (DecisionError, mac_batch.Refused, coverage.CoverageError, OSError, UnicodeError) as error:
        print(f"ci_mac_needed: {error}", file=sys.stderr)
        return 1
    for why in found[:40]:
        print(f"macOS: {why}")
    if len(found) > 40:
        print(f"... and {len(found) - 40} more")
    answer = f"needed={'true' if found else 'false'}"
    print(answer)
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a", encoding="utf-8") as stream:
            stream.write(answer + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

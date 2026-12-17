#!/usr/bin/env python3
"""Report how the ottto-service module tree measures up to its layout rules.

Scope: everything under crates/ottto-service/src/. Each finding belongs to one
rule. The check reports and exits 0; `--enforce <rule,...>` makes findings of
those rules fail (exit 1). Notes never fail.

`--enforce-new --base <ref>` additionally checks .rs files added against the
base. An added production file anywhere in the repository fails over 3,000
lines and warns over 1,500. An added file under crates/ottto-service/src/ also
fails when it is named mod.rs or, for a production file, when it has no `//!`
module doc. Exact (R100) renames are not added files; test files are excluded
from the line ceiling and the module doc. Existing files stay report-only
unless their rules are explicitly enforced with --enforce (CI enforces size
and, with a base, source-gates).

  size          a .rs file over 3,000 lines needs a row in
                scripts/source_layout_limits.tsv and must stay under it. The
                ceilings are a ratchet: against the base commit no row may rise
                and their total may not rise. A row may rise only to what the
                base already holds: its row, or its length there when that is
                over 3,000 (a row that records an unenforced gap; with size
                enforced, that length never passes the row). A file under
                3,000 at the base cannot start a row; only a path that is new
                at the base can (a split or a move, within the total). Over
                1,500 lines is a note.
  tree          every .rs file is reachable by `mod` from the crate root; every
                module directory has its `<dir>.rs`; no `mod.rs`; files other
                than .rs only under tests/fixtures/ and
                state_v2/sqlite/migrations/*.sql (and the native .c and .m
                shims directly in src/).
  budget        at most 25 entries per directory; at most 3 directories below
                a top-level module directory (snapshots/sources/claude/census/x.rs
                is 3), 5 inside a tests/ directory.
  path-include  `#[path]` and item-level `include!` only as listed in
                scripts/source_layout_includes.tsv, a list that may only shrink:
                against the base commit a new row must replace a removed row
                of the same kind and target file name (a moved include).
  names         no generic stems (util(s), helper(s), misc, common, shared,
                base, core, types, stuff, tmp, new, old) in any `_` part of a
                file or directory name, and no coded stems (a1_, e2_, g7_,
                p2_, stage2, fe_, h123).
  header        a non-test .rs file starts with a `//!` module doc.
  stutter       a file or directory name does not start with its parent
                directory's name.
  tests         a `#[test]` attribute only in a file named tests.rs, under a
                tests/ directory, or in a file's own inline `mod tests`.
  isolation     inside a source (snapshots/sources/<src>.rs and everything
                under snapshots/sources/<src>/) no path names
                `sources::<other source>`.
  test-stem     no file stem ends in `_tests` outside a tests/ directory
                (tests live in tests.rs or under tests/).
  flat          the number of .rs files directly in each directory listed in
                scripts/source_layout_flat.tsv stays at or under its ceiling.
                The ceilings are a ratchet: against the base commit no row may
                rise or disappear while its directory exists.
  source-gates  in shared production code, tests for named source variants
                with ==, !=, matches!, if let, while let or let ... else.
                The totals for SnapshotSource and SourceKind may not rise
                above the base commit, each counted separately.

Exit status: 0, or 1 when an enforced rule has findings, 2 on a usage error (or a
setup error while a rule is enforced).
"""

from __future__ import annotations

import argparse
import os
import posixpath
import re
import subprocess
import sys
from bisect import bisect_left
from collections.abc import Iterator
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

import rust_source_tree as rst

CRATE = "crates/ottto-service"
SCOPE_DIR = f"{CRATE}/src"
LIMITS = "scripts/source_layout_limits.tsv"
INCLUDES = "scripts/source_layout_includes.tsv"
FLAT = "scripts/source_layout_flat.tsv"
RULES = ("size", "tree", "budget", "path-include", "names", "header", "stutter", "tests", "isolation",
         "test-stem", "flat", "source-gates")
SOURCE_ENUMS = ("SnapshotSource", "SourceKind")
SOURCE_VARIANTS = {"ClaudeCode", "Codex", "Pi"}
MAX_LINES, NOTE_LINES = 3000, 1500
MAX_ENTRIES, MAX_DEPTH, TESTS_EXTRA_DEPTH = 25, 3, 2
BANNED = {"util", "utils", "helper", "helpers", "misc", "common", "shared", "base", "core", "types",
          "stuff", "tmp", "new", "old"}
BANNED_EXCEPTIONS = {"kinds_misc"}
CODED = [re.compile(pattern) for pattern in (
    r"^[a-z]\d+_", r"(?:^|_)e2_", r"(?:^|_)g7_", r"(?:^|_)p\d+_", r"(?:^|_)stage\d", r"(?:^|_)fe_",
    r"(?:^|_)h\d{3}(?:_|$)",
)]


@dataclass
class Finding:
    rule: str
    path: str
    message: str
    note: bool = False
    new_file: bool = False


def line_count(data: bytes) -> int:
    return data.count(b"\n") + (1 if data and not data.endswith(b"\n") else 0)


def read_table(text: str | None, columns: int, where: str) -> list[tuple[str, ...]]:
    rows = []
    for number, line in enumerate((text or "").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = tuple(line.split("\t"))
        if len(fields) != columns:
            raise rst.SourceError(f"{where}:{number}: expected {columns} tab-separated fields")
        rows.append(fields)
    return rows


def limits_table(text: str | None, where: str) -> dict[str, int]:
    table = {}
    for path, ceiling in read_table(text, 2, where):
        if not ceiling.isdigit():
            raise rst.SourceError(f"{where}: ceiling for {path} is not a number: {ceiling}")
        table[path] = int(ceiling)
    return table


def scope_files(root: Path) -> list[str]:
    found = []
    for directory, dirs, files in os.walk(root / SCOPE_DIR):
        dirs.sort()
        for name in sorted(files):
            found.append(Path(directory, name).relative_to(root).as_posix())
    return found


def scope_dirs(root: Path) -> list[str]:
    found = []
    for directory, dirs, _ in os.walk(root / SCOPE_DIR):
        dirs.sort()
        found.append(Path(directory).relative_to(root).as_posix())
    return found


def inside(path: str) -> str:
    """`path` relative to the crate's src directory ('' for the directory itself)."""
    return posixpath.relpath(path, SCOPE_DIR) if path != SCOPE_DIR else ""


def is_fixture(path: str) -> bool:
    rel = inside(path)
    return (rel.startswith("tests/fixtures/") or "/tests/fixtures/" in rel
            or bool(re.match(r"^snapshots/state_v2/sqlite/migrations/[^/]+\.sql$", rel)))


def is_native_shim(path: str) -> bool:
    """A C or Objective-C source directly in src/, compiled by the crate's build script."""
    return posixpath.dirname(path) == SCOPE_DIR and path.endswith((".c", ".m"))


def is_test_file(path: str) -> bool:
    stem = posixpath.basename(path)[:-3]
    return stem == "tests" or stem.endswith("_tests") or "tests" in path.split("/")[:-1]


def added_files(root: Path, base: str) -> set[str]:
    """Every .rs file added against the base; an exact rename is not an added file."""
    added = rst.git(root, "diff", "--find-renames=100%", "--diff-filter=A", "--name-only", "-z",
                    base, "HEAD", "--")
    return {path for path in added.split("\0") if path.endswith(".rs")}


def module_depth(path: str) -> int:
    """Directories between the file's top-level module directory and the file."""
    return max(0, len(inside(path).split("/")) - 2)


def base_allowance(path: str, base_limits: dict[str, int], base_lines: dict[str, int]) -> int:
    """The ceiling the base already holds for a path: its row, or its length there over MAX_LINES."""
    lines = base_lines.get(path, 0)
    return max(base_limits.get(path, 0), lines if lines > MAX_LINES else 0)


def check_size(root: Path, files: list[str], limits: dict[str, int], base_limits: dict[str, int] | None,
               out: list[Finding], new_files: set[str] = frozenset(),
               base_lines: dict[str, int] | None = None) -> None:
    for path in files:
        if not path.endswith(".rs"):
            continue
        lines = line_count((root / path).read_bytes())
        if path in new_files:
            if lines > MAX_LINES:
                out.append(Finding("size", path, f"new file: {lines} lines, over {MAX_LINES}", new_file=True))
            elif lines > NOTE_LINES:
                out.append(Finding("size", path, f"new file: {lines} lines, over {NOTE_LINES}",
                                   note=True, new_file=True))
            if path not in limits:
                continue
            # A row it brings along must already hold it, or the next change fails on it.
        ceiling = limits.get(path)
        if ceiling is not None:
            if lines > ceiling:
                out.append(Finding("size", path, f"{lines} lines, over its ceiling of {ceiling} in {LIMITS}"))
            elif lines <= MAX_LINES:
                out.append(Finding("size", path, f"{lines} lines; its row in {LIMITS} can go", note=True))
            elif lines < ceiling:
                out.append(Finding("size", path, f"{lines} lines; its ceiling can fall from {ceiling}", note=True))
        elif lines > MAX_LINES:
            out.append(Finding("size", path, f"{lines} lines, over {MAX_LINES} and not in {LIMITS}"))
        if lines > NOTE_LINES and not (ceiling is not None or lines > MAX_LINES):
            out.append(Finding("size", path, f"{lines} lines, over {NOTE_LINES}", note=True))
    for path in sorted(set(limits) - set(files)):
        out.append(Finding("size", path, f"row in {LIMITS} for a file that does not exist"))
    if base_limits is not None:
        base_lines = base_lines or {}
        allowed = {path: base_allowance(path, base_limits, base_lines) for path in set(limits) | set(base_limits)}
        for path, ceiling in sorted(limits.items()):
            if path in base_limits or allowed[path]:
                if ceiling > allowed[path]:
                    out.append(Finding("size", path, f"ceiling rose from {allowed[path]} to {ceiling}"))
            elif path in base_lines:
                # Existed at base under the limit: a row would let it grow past it. Only a path new
                # at base (a split or a move, governed by the total) may start a row.
                out.append(Finding("size", path, f"row of {ceiling} for a file of {base_lines[path]} lines "
                                                 f"at base, under {MAX_LINES}"))
        if sum(limits.values()) > sum(allowed.values()):
            out.append(Finding("size", LIMITS, f"ceilings total {sum(limits.values())}, "
                                               f"up from {sum(allowed.values())} at base"))


def check_tree(root: Path, files: list[str], dirs: list[str], tree: rst.Tree, out: list[Finding],
               added: set[str] = frozenset()) -> None:
    for path in files:
        if path.endswith(".rs"):
            if path not in tree.contexts:
                out.append(Finding("tree", path, "not reachable by mod from the crate root"))
            if posixpath.basename(path) == "mod.rs":
                out.append(Finding("tree", path, "mod.rs; name the module file after its directory",
                                   new_file=path in added))
        elif not is_fixture(path) and not is_native_shim(path):
            out.append(Finding("tree", path, "not a .rs file outside tests/fixtures/ and "
                                             "state_v2/sqlite/migrations/*.sql"))
    for directory in dirs:
        has_rs = directory != SCOPE_DIR and any(name.endswith(".rs") for name in os.listdir(root / directory))
        if has_rs and not (root / f"{directory}.rs").is_file():
            out.append(Finding("tree", directory, f"module directory without {posixpath.basename(directory)}.rs"))


def check_budget(root: Path, files: list[str], dirs: list[str], out: list[Finding]) -> None:
    for directory in dirs:
        if is_fixture(f"{directory}/x") or inside(directory).startswith("snapshots/state_v2/sqlite/migrations"):
            continue
        entries = len(os.listdir(root / directory))
        if entries > MAX_ENTRIES:
            out.append(Finding("budget", directory, f"{entries} entries, over {MAX_ENTRIES}"))
    for path in files:
        if not path.endswith(".rs"):
            continue
        depth = module_depth(path)
        limit = MAX_DEPTH + (TESTS_EXTRA_DEPTH if "tests" in inside(path).split("/") else 0)
        if depth > limit:
            out.append(Finding("budget", path, f"module depth {depth}, over {limit}"))


def link_rows(tree: rst.Tree, files: list[str]) -> list[tuple[str, str, str]]:
    in_scope = set(files)
    return sorted({(link.file, link.how, link.literal or "") for link in tree.links
                   if link.how in ("path", "include") and (link.file in in_scope or link.target in in_scope)})


def check_path_include(rows: list[tuple[str, str, str]], allowed: list[tuple[str, ...]],
                       base_allowed: list[tuple[str, ...]] | None, out: list[Finding]) -> None:
    allowed_set = set(allowed)
    for row in rows:
        if row not in allowed_set:
            out.append(Finding("path-include", row[0], f"{'#[path]' if row[1] == 'path' else 'include!'} "
                                                       f"\"{row[2]}\" is not in {INCLUDES}"))
    for row in sorted(allowed_set - set(rows)):
        out.append(Finding("path-include", row[0], f"row \"{row[2]}\" in {INCLUDES} can go", note=True))
    if base_allowed is None:
        return
    if len(allowed) > len(base_allowed):
        out.append(Finding("path-include", INCLUDES, f"{len(allowed)} rows, up from {len(base_allowed)} at base"))
    # A new row is only a relocated old one: same kind and target file name.
    gone = [row for row in base_allowed if row not in allowed_set]
    for row in [row for row in allowed if row not in set(base_allowed)]:
        twin = next((old for old in gone if old[1] == row[1]
                     and posixpath.basename(old[2]) == posixpath.basename(row[2])), None)
        if twin is None:
            out.append(Finding("path-include", row[0], f"row \"{row[2]}\" in {INCLUDES} is new, not a relocated row"))
        else:
            gone.remove(twin)


def names_of(files: list[str], dirs: list[str]) -> list[tuple[str, str]]:
    """(path, stem) of every .rs file and module directory in scope."""
    named = [(path, posixpath.basename(path)[:-3]) for path in files if path.endswith(".rs")]
    named += [(directory, posixpath.basename(directory)) for directory in dirs
              if directory != SCOPE_DIR and not is_fixture(f"{directory}/x")
              and "/tests/fixtures/" not in f"/{inside(directory)}/"]
    return named


def check_names(named: list[tuple[str, str]], out: list[Finding]) -> None:
    for path, stem in named:
        banned = sorted(set(stem.split("_")) & BANNED)
        if banned and stem not in BANNED_EXCEPTIONS:
            out.append(Finding("names", path, f"generic stem {', '.join(banned)}"))
        coded = [found.group().strip("_") for found in (pattern.search(stem) for pattern in CODED) if found]
        if coded:
            out.append(Finding("names", path, f"coded stem {', '.join(dict.fromkeys(coded))}"))


def check_header(root: Path, files: list[str], source: rst.Source, out: list[Finding],
                 added: set[str] = frozenset()) -> None:
    for path in files:
        if not path.endswith(".rs") or is_test_file(path):
            continue
        try:
            items = source.lexed(path).items
        except rst.SourceError as error:
            out.append(Finding("header", path, f"cannot read: {error}"))
            continue
        first = next((item for item in items if item.kind != "comment"), None)
        if first is None or first.kind != "inner-doc":
            out.append(Finding("header", path, "no //! module doc at the top", new_file=path in added))


def check_stutter(named: list[tuple[str, str]], out: list[Finding]) -> None:
    for path, stem in named:
        parent = posixpath.basename(posixpath.dirname(path))
        if stem == parent or stem.startswith(f"{parent}_"):
            out.append(Finding("stutter", path, f"name starts with its directory name {parent}"))


def test_attrs(lexed: rst.Lexed) -> int:
    """Outer test attributes (`#[test]`, `#[tokio::test]`, ...) in the file's code, outside its inline `mod tests`."""
    count = 0
    own = [(item.start, item.end) for item in lexed.items if item.kind == "mod" and item.name == "tests"]
    for index, token in enumerate(lexed.tokens):
        if any(start <= token.start < end for start, end in own):
            continue
        if lexed.is_punct(index, "#"):
            bracket = lexed.next_code(index + 1)
            if lexed.is_punct(bracket, "[") and rst.is_test_attr(
                    lexed.text[token.start:lexed.tokens[lexed.match[bracket]].end]):
                count += 1
    return count


def check_tests(files: list[str], source: rst.Source, out: list[Finding]) -> None:
    for path in files:
        if (not path.endswith(".rs") or posixpath.basename(path) == "tests.rs"
                or "tests" in inside(path).split("/")[:-1]):
            continue
        try:
            count = test_attrs(source.lexed(path))
        except rst.SourceError as error:
            out.append(Finding("tests", path, f"cannot read: {error}"))
            continue
        if count:
            out.append(Finding("tests", path, f"{count} #[test] outside tests.rs, tests/ and an inline mod tests"))


def source_of(path: str) -> str | None:
    """The source (`claude`, `codex`, ...) whose subtree holds `path`, if any."""
    parts = inside(path).split("/")
    if parts[:2] != ["snapshots", "sources"] or len(parts) < 3 or (len(parts) == 3 and not parts[2].endswith(".rs")):
        return None
    return parts[2].removesuffix(".rs")


def check_isolation(files: list[str], source: rst.Source, out: list[Finding]) -> None:
    for path in files:
        own = source_of(path) if path.endswith(".rs") else None
        if own is None:
            continue
        try:
            lexed = source.lexed(path)
        except rst.SourceError as error:
            out.append(Finding("isolation", path, f"cannot read: {error}"))
            continue
        named: dict[str, list[int]] = {}
        for index in range(len(lexed.tokens)):
            if not lexed.is_ident(index, "sources"):
                continue
            first = lexed.next_code(index + 1)
            second = lexed.next_code(first + 1)
            other = lexed.next_code(second + 1)
            if (lexed.is_punct(first, ":") and lexed.is_punct(second, ":") and lexed.is_ident(other)
                    and lexed.tok(other) != own):
                named.setdefault(lexed.tok(other), []).append(lexed.line(lexed.tokens[index].start))
        for other, lines in sorted(named.items()):
            out.append(Finding("isolation", path, f"names sources::{other} on line(s) "
                                                  f"{', '.join(map(str, lines))}"))


def shared_tokens(lexed: rst.Lexed, items: list[rst.Item]) -> Iterator[int]:
    """Code token indices outside test items, including members of modules and impls."""
    for item in items:
        if ((item.kind == "mod" and item.name == "tests")
                or any("".join(attr.split()) == "#[cfg(test)]" for attr in item.attrs)):
            continue
        if item.members is not None:
            yield from shared_tokens(lexed, item.members)
        else:
            for i in range(item.first_token, item.last_token + 1):
                if lexed.tokens[i].kind not in ("ws", "comment", "doc", "idoc"):
                    yield i


def source_gate_lines(lexed: rst.Lexed) -> dict[str, list[int]]:
    """Line of each comparison operator, matches! or let in shared code."""
    code = list(shared_tokens(lexed, lexed.items))
    words = [lexed.tok(i) for i in code]

    def until(i: int, stops: set[str]) -> int:
        """Find a token at this depth, skipping balanced groups."""
        while i < len(code) and words[i] not in stops and words[i] not in rst.CLOSE:
            if code[i] in lexed.match:
                i = bisect_left(code, lexed.match[code[i]])
            i += 1
        return i

    # The lexer does not split items inside function and trait bodies.
    variants = {}
    skip = 0
    for i, word in enumerate(words):
        if i < skip:
            continue
        if ((word == "mod" and words[i+1:i+3] == ["tests", "{"])
                or (word == "#" and words[i+1:i+7] == ["[", "cfg", "(", "test", ")", "]"])):
            end = until(i + 1, {"{", ";"})
            if end < len(code) and words[end] == "{":
                end = bisect_left(code, lexed.match[code[end]])
            skip = end + 1
        elif (word in SOURCE_ENUMS and i + 3 < len(words) and words[i+1:i+3] == [":", ":"]
              and words[i+3] in SOURCE_VARIANTS and words[i+4:i+6] != [":", ":"]):
            variants[i] = word

    # Claim nested patterns first. Key by operator or pattern so alternatives count once.
    gates = {enum: set() for enum in SOURCE_ENUMS}
    for i in reversed(range(len(words))):
        if not variants:
            break
        word = words[i]
        if word == "matches" and words[i+1:i+3] == ["!", "("]:
            end = until(i + 3, {")"})
        elif word == "let":
            end = until(i + 1, {"=", ";"})
            if end >= len(words) or words[end] != "=":
                continue
            if not i or words[i-1] not in ("if", "while"):
                after = until(end + 1, {"else", ";"})
                if after >= len(words) or words[after] != "else":
                    continue
        else:
            continue
        for pos in range(i + 1, end):
            if pos in variants:
                gates[variants.pop(pos)].add(i)

    comparisons = (["=", "="], ["!", "="])
    for i, enum in variants.items():
        if words[i+4:i+6] in comparisons:
            gates[enum].add(i + 4)
        # Walk back over a qualified path and any borrow or dereference.
        start = i
        while start >= 3 and words[start-2:start] == [":", ":"] and lexed.is_ident(code[start-3]):
            start -= 3
        if start >= 2 and words[start-2:start] == [":", ":"]:
            start -= 2
        while start and words[start-1] in ("&", "*"):
            start -= 1
        if (start >= 2 and words[start-2:start] in comparisons
                and (i + 4 == len(words) or words[i+4] not in (".", "(", "[", "as", "?"))):
            gates[enum].add(start - 2)
    return {enum: [lexed.line(lexed.tokens[code[i]].start) for i in sorted(indices)]
            for enum, indices in gates.items()}


def check_source_gates(files: list[str], source: rst.DirSource, base: str | None,
                       out: list[Finding]) -> dict[str, int]:
    # Identical file contents at the base and in the checkout need only one scan.
    cache = {}

    def collect(tree: rst.Source, paths: list[str]) -> dict[str, dict[str, list[int]]]:
        found = {enum: {} for enum in SOURCE_ENUMS}
        for path in paths:
            if (not path.startswith(SCOPE_DIR + "/") or not path.endswith(".rs")
                    or is_test_file(path) or source_of(path) is not None):
                continue
            data = tree.read_bytes(path)
            if b"SnapshotSource" not in data and b"SourceKind" not in data:
                continue
            if data not in cache:
                cache[data] = source_gate_lines(tree.lexed(path))
            for enum, lines in cache[data].items():
                if lines:
                    found[enum][path] = lines
        return found

    now = collect(source, files)
    totals = {enum: sum(map(len, paths.values())) for enum, paths in now.items()}
    if not base:
        return totals
    with closing(rst.GitSource(source.root, base)) as previous:
        then = collect(previous, previous.files())
    for enum, total in totals.items():
        old = sum(map(len, then[enum].values()))
        if total < old:
            out.append(Finding("source-gates", SCOPE_DIR, f"{enum} gates fell from {old} to {total}", note=True))
        if total <= old:
            continue
        out.append(Finding("source-gates", SCOPE_DIR, f"{enum} gates rose from {old} to {total}. "
                           "Answer per source in a method that matches every source with no _ arm, "
                           "or in an item on the source's marker type."))
        for path, lines in sorted(now[enum].items()):
            before = len(then[enum].get(path, []))
            if len(lines) > before:
                out.append(Finding("source-gates", path, f"{enum} gates rose from {before} to {len(lines)} "
                                   f"on line(s) {', '.join(map(str, lines))}"))
    return totals


def check_test_stem(named: list[tuple[str, str]], out: list[Finding]) -> None:
    for path, stem in named:
        if path.endswith(".rs") and stem.endswith("_tests") and "tests" not in inside(path).split("/")[:-1]:
            out.append(Finding("test-stem", path, "stem ends in _tests; use tests.rs or tests/<topic>.rs"))


def check_flat(root: Path, ceilings: dict[str, int], base_ceilings: dict[str, int] | None,
               out: list[Finding]) -> None:
    for directory, ceiling in sorted(ceilings.items()):
        if not (root / directory).is_dir():
            out.append(Finding("flat", directory, f"row in {FLAT} for a directory that does not exist"))
            continue
        count = sum(1 for name in os.listdir(root / directory)
                    if name.endswith(".rs") and (root / directory / name).is_file())
        if count > ceiling:
            out.append(Finding("flat", directory, f"{count} .rs files directly in it, over its ceiling of {ceiling} "
                                                  f"in {FLAT}; put a new file in the folder of its feature"))
        elif count < ceiling:
            out.append(Finding("flat", directory, f"{count} .rs files; its ceiling can fall from {ceiling}", note=True))
    for directory, ceiling in sorted((base_ceilings or {}).items()):
        if directory not in ceilings:
            if (root / directory).is_dir():
                out.append(Finding("flat", directory, f"its row is gone from {FLAT}"))
        elif ceilings[directory] > ceiling:
            out.append(Finding("flat", directory, f"ceiling rose from {ceiling} to {ceilings[directory]}"))


def base_text(repo: Path, base: str, path: str) -> str | None:
    try:
        return rst.git(repo, "show", f"{base}:{path}")
    except rst.SourceError:
        return None


def base_line_count(repo: Path, base: str, path: str) -> int | None:
    """Lines of a file at the base, counted on its bytes like line_count; None when absent."""
    done = subprocess.run(["git", "-C", str(repo), "cat-file", "blob", f"{base}:{path}"],
                          capture_output=True, check=False)
    return line_count(done.stdout) if done.returncode == 0 else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=".", help="repository root (default: .)")
    parser.add_argument("--base", help="base commit for the ratchets (default: merge-base of origin/main and HEAD, "
                                       "skipped when there is none)")
    parser.add_argument("--enforce", default="", metavar="RULE,...", help=f"fail on these rules: {', '.join(RULES)}")
    parser.add_argument("--enforce-new", action="store_true",
                        help="fail on added production .rs files over 3,000 lines (warn over 1,500), on an added "
                             "mod.rs and on an added production file without a //! module doc")
    args = parser.parse_args(argv)
    root = Path(args.root)
    enforce = {rule for rule in args.enforce.split(",") if rule}
    unknown = sorted(enforce - set(RULES))
    if unknown:
        print(f"source-layout: unknown rule {', '.join(unknown)} (rules: {', '.join(RULES)})", file=sys.stderr)
        return 2
    findings: list[Finding] = []
    try:
        base = args.base
        if base is None:
            try:
                base = rst.default_base(root)
            except rst.SourceError:
                base = None
        if args.enforce_new and not base:
            raise rst.SourceError("--enforce-new needs --base or a merge-base with origin/main")
        added = added_files(root, base) if args.enforce_new else set()
        new_files = {path for path in added if not is_test_file(path)}
        source = rst.DirSource(root)
        limits = limits_table((root / LIMITS).read_text(encoding="utf-8"), LIMITS)
        allowed = read_table((root / INCLUDES).read_text(encoding="utf-8"), 3, INCLUDES)
        ceilings = limits_table((root / FLAT).read_text(encoding="utf-8"), FLAT)
        base_limits = base_allowed = base_ceilings = base_lines = None
        if base:
            limits_then, allowed_then = base_text(root, base, LIMITS), base_text(root, base, INCLUDES)
            ceilings_then = base_text(root, base, FLAT)
            base_ceilings = limits_table(ceilings_then, f"{base}:{FLAT}") if ceilings_then is not None else None
            base_limits = limits_table(limits_then, f"{base}:{LIMITS}") if limits_then is not None else None
            if base_limits is not None:
                base_lines = {}
                for path in sorted(set(limits) | set(base_limits)):
                    lines = base_line_count(root, base, path)
                    if lines is not None:
                        base_lines[path] = lines
            base_allowed = read_table(allowed_then, 3, f"{base}:{INCLUDES}") if allowed_then is not None else None
        files, dirs = scope_files(root), scope_dirs(root)
        tree = rst.crate_tree(source, CRATE)
        gate_totals = check_source_gates(files, source, base, findings)
    except (OSError, rst.SourceError) as error:
        print(f"source-layout: {error}", file=sys.stderr)
        # A report never blocks a change; an enforced check does.
        return 2 if enforce or args.enforce_new else 0
    check_size(root, sorted(set(files) | new_files), limits, base_limits, findings, new_files, base_lines)
    check_tree(root, files, dirs, tree, findings, added)
    check_budget(root, files, dirs, findings)
    check_path_include(link_rows(tree, files), allowed, base_allowed, findings)
    named = names_of(files, dirs)
    check_names(named, findings)
    check_header(root, files, source, findings, added)
    check_stutter(named, findings)
    check_tests(files, source, findings)
    check_isolation(files, source, findings)
    check_test_stem(named, findings)
    check_flat(root, ceilings, base_ceilings, findings)
    for finding in findings:
        kind = ("warning" if finding.new_file else "note") if finding.note else finding.rule
        print(f"source-layout: {kind}: {finding.path}: {finding.message}")
    counts = {rule: sum(1 for f in findings if f.rule == rule and not f.note) for rule in RULES}
    notes = sum(1 for f in findings if f.note)
    rs_files = sum(1 for path in files if path.endswith(".rs"))
    print(f"source-layout: {rs_files} .rs files, {len(files) - rs_files} other files, {len(dirs)} directories; "
          + ", ".join(f"{rule} {count}" for rule, count in counts.items()) + f"; {notes} notes"
          + "; source gates " + ", ".join(f"{enum} {count}" for enum, count in gate_totals.items())
          + ("" if base else "; ratchets not compared (no base)"))
    failing = {rule: counts[rule] for rule in sorted(enforce) if counts[rule]}
    if any(f.new_file and not f.note for f in findings):
        print("source-layout: added files break the rules for new files (line ceiling, mod.rs, //! module doc)",
              file=sys.stderr)
        return 1
    if failing:
        print(f"source-layout: enforced rules with findings: {', '.join(failing)}", file=sys.stderr)
        return 1
    mode = 'enforced: ' + ', '.join(sorted(enforce)) if enforce else 'report only'
    print(f"source-layout: {mode}" + ("; rules for new files enforced" if args.enforce_new else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Measure what each ottto-service lib test covers, and which tests add nothing.

Runs only inside the dispatch-only `Test value` workflow. Subcommands:

- inventory: list the selected lib tests from the plain test binary and map
  each one to its source file, tags and protection reasons (static scan).
- run: run every selected test alone, once in the plain binary (wall time,
  pass) and twice in the coverage-instrumented binary (covered production
  lines). A test counts as measured only if it passed every run and both
  coverage runs covered the same lines.
- analyze: round 1 of the cut rule. Per file, in slowest-first order, a
  measured, unprotected test is a candidate when every production line it
  covers is still covered by another surviving test of the same file. Writes
  value.csv and a Markdown summary.
- replay: run a file's survivors and candidates on a rebuilt binary (for
  example one with a known fix reverted) and report which of them fail.
- mutants: pick a mutant sample on lines the candidates covered, and compare
  two cargo-mutants outcome files (candidates alone, then survivors alone).

A test is never a candidate when it is protected: a class tag ([money],
[regress], [format], [off=main]), a money suite or oracle module, a
--require-pass receipt, a money_equivalence fixture name, a name listed in
--core, a test that reads source or fixture files, or a test covering fewer
than --min-lines production lines (coverage cannot judge a guard or data test).
"""

from __future__ import annotations

import argparse
import ast
import csv
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ci_runtime_tests as runner
import libtest_log
import rust_source_tree as rst

CRATE = "crates/ottto-service"
LIB_TARGET = "ottto_service"
TAGS = re.compile(r"\[(money|regress|format|off=main|behaviour)\]")
PROTECTED_TAGS = {"money", "regress", "format", "off=main"}
# Reads from the file system (not sockets): direct std::fs calls, file opens,
# compile-time includes and fixture paths.
READS_FILES = re.compile(r"include_str!|include_bytes!|\bfs::read\w*|\bread_dir\b|File::open|OpenOptions|fixtures/")
CFG_ATTR = re.compile(r"^#\[\s*cfg\s*\((.*)\)\s*\]$", re.DOTALL)
ONE_FAILED = re.compile(r"^test result: FAILED\. 0 passed; 1 failed;", re.MULTILINE)
BROAD_MODULES = frozenset({"snapshots", "snapshot_sync"})
IGNORE_FILES = r"/\.cargo/|/rustc/|/tests/|_tests\.rs$|/tests\.rs$|fixture|test_scratch\.rs$"


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows), encoding="utf-8")


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


# ------------------------------------------------------------------ inventory


def lib_test_binary(build_json: Path) -> str:
    """The ottto-service lib test executable from `cargo test --no-run --message-format=json`."""
    found = []
    for line in build_json.read_text(encoding="utf-8").splitlines():
        try:
            message = json.loads(line)
        except ValueError:
            continue
        target = message.get("target", {})
        if (
            message.get("reason") == "compiler-artifact"
            and message.get("executable")
            and message.get("profile", {}).get("test")
            and target.get("name") == LIB_TARGET
            and "lib" in target.get("kind", [])
        ):
            found.append(message["executable"])
    if len(found) != 1:
        raise SystemExit(f"expected one {LIB_TARGET} lib test binary in {build_json}, found {found}")
    return found[0]


def test_only(attrs) -> bool:
    """True when a `#[cfg(...)]` among `attrs` keeps the item out of production:
    `cfg(test)` or `cfg(all(..., test, ...))`. `any(...)` and `not(test)` do not."""
    for attr in attrs:
        found = CFG_ATTR.match(attr.strip())
        if not found:
            continue
        condition = re.sub(r"\s+", "", found.group(1))
        if condition == "test":
            return True
        if condition.startswith("all(") and condition.endswith(")"):
            depth, part, parts = 0, "", []
            for char in condition[4:-1]:
                depth += char == "("
                depth -= char == ")"
                if char == "," and depth == 0:
                    parts.append(part)
                    part = ""
                else:
                    part += char
            if "test" in [*parts, part]:
                return True
    return False


def test_only_spans(lexed) -> list[tuple[int, int]]:
    """Line spans of every construct under a test-only `#[cfg(...)]`, at any depth:
    items, impl members and statements inside function bodies. The construct ends
    at the first `;` or `,` at its own depth, or at a closing `}` not followed by
    `else`, `.`, `?` or `;`."""
    tokens, spans = lexed.tokens, []
    index = 0
    while index < len(tokens):
        if not (lexed.is_punct(index, "#") and lexed.is_punct(lexed.next_code(index + 1), "[")):
            index += 1
            continue
        open_at = lexed.next_code(index + 1)
        close_at = lexed.match[open_at]
        attr = lexed.text[tokens[index].start:tokens[close_at].end]
        if not test_only([attr]):
            index = close_at + 1
            continue
        cursor = lexed.next_code(close_at + 1)
        while lexed.is_punct(cursor, "#"):  # further attributes on the same construct
            cursor = lexed.next_code(lexed.match[lexed.next_code(cursor + 1)] + 1)
        end = cursor
        while cursor < len(tokens):
            if tokens[cursor].kind == "punct" and lexed.text[tokens[cursor].start] in ";,":
                end = cursor
                break
            if cursor in lexed.match:
                closer = lexed.match[cursor]
                end = closer
                following = lexed.next_code(closer + 1)
                if lexed.text[tokens[cursor].start] == "{" and not (
                    lexed.is_ident(following, "else")
                    or any(lexed.is_punct(following, char) for char in ".?;")
                ):
                    break
                cursor = following
                continue
            if tokens[cursor].kind == "punct" and lexed.text[tokens[cursor].start] in ")]}":
                break  # the enclosing construct closed first
            end = cursor
            cursor = lexed.next_code(cursor + 1)
        last = tokens[min(end, len(tokens) - 1)]
        spans.append((lexed.line(tokens[index].start), lexed.line(last.end)))
        index = close_at + 1
    return spans


QUALIFIED_CALL = re.compile(r"\b(\w+)::(\w+)\s*(?:::<[^>]*>)?\s*\(")


def impl_type(header: str) -> str | None:
    """The self type of an `impl` header: `impl<T> Trait for path::Type<T>` -> `Type`."""
    target = header.split(" for ", 1)[1] if " for " in header else header.removeprefix("impl")
    target = re.sub(r"^\s*<[^>]*>", "", target)
    names = re.findall(r"[A-Za-z_]\w*", re.sub(r"<.*", "", target))
    return names[-1] if names else None


def module_stem(path: str) -> str:
    """The module name a file defines: its stem, or its folder for mod.rs."""
    stem = Path(path).stem
    return Path(path).parent.name if stem == "mod" else stem


class Readers:
    """Calls that reach a file-system read: by a crate-unique name, or as
    `<module>::<name>(` or `<Type>::<name>(` naming the file or impl type that
    defines a reading fn, or a reading
    helper of the same test file."""

    def __init__(self, unique: set[str], qualified: set[tuple[str, str]], local: dict[str, set[str]],
                 by_file: dict[str, set[str]]):
        self.unique, self.qualified, self.local, self.by_file = unique, qualified, local, by_file
        self._unique = calls_any(unique)

    def called_from(self, path: str, body: str, extra: set[str] = frozenset()) -> bool:
        if self._unique and self._unique.search(body):
            return True
        parent = parent_module_file(path, self.by_file)
        for module, name in QUALIFIED_CALL.findall(body):
            if (module, name) in self.qualified or (module == "super" and name in self.by_file.get(parent, set())):
                return True
        # A bare call to a reading fn of this file or of the module the test file belongs to.
        nearby = self.local.get(path, set()) | self.by_file.get(path, set()) | self.by_file.get(parent, set())
        local = calls_any(nearby | set(extra))
        return bool(local and local.search(body))


def parent_module_file(path: str, known) -> str:
    """For a test file `x/tests.rs`, `x/y_tests.rs` or `x/tests/z.rs`: the file of module `x`."""
    folder = Path(path).parent
    if folder.name == "tests":
        folder = folder.parent
    for candidate in (f"{folder}.rs", f"{folder}/mod.rs"):
        if candidate in known:
            return candidate
    return f"{folder}.rs"


def calls_any(names: set[str]) -> re.Pattern | None:
    if not names:
        return None
    return re.compile(rf"\b(?:{'|'.join(map(re.escape, sorted(names)))})\s*(?:::<[^>]*>)?\s*\(")


def file_readers(helpers: list[tuple[str, str, bool, str, str | None]]) -> Readers:
    """Which helper fns read the file system. `helpers` is (file, name, in test
    code, body) for every non-test fn in the crate.

    - Production: a fn whose body reads directly, reached by a crate-unique name
      or by a `<module>::<name>(` call naming its file (a shared bare name such
      as `new` or `open` cannot be told apart, so it is not followed).
    - Test code: per file, a helper that reads directly, calls such a
      production reader, or calls another reading helper of the same file."""
    counts: dict[str, int] = {}
    for _, name, _, _, _ in helpers:
        counts[name] = counts.get(name, 0) + 1
    direct = [(file, name, owner) for file, name, in_test, body, owner in helpers
              if not in_test and READS_FILES.search(body)]
    by_file: dict[str, set[str]] = {}
    for file, name, _ in direct:
        by_file.setdefault(file, set()).add(name)
    readers = Readers({name for _, name, _ in direct if counts[name] == 1},
                      {(module_stem(file), name) for file, name, _ in direct}
                      | {(owner, name) for _, name, owner in direct if owner}, {}, by_file)
    by_file: dict[str, list[tuple[str, str]]] = {}
    for file, name, in_test, body, _ in helpers:
        if in_test:
            by_file.setdefault(file, []).append((name, body))
    for file, fns in by_file.items():
        found: set[str] = set()
        while True:
            grown = found | {
                name for name, body in fns
                if READS_FILES.search(body) or readers.called_from(file, body, found)
            }
            if grown == found:
                break
            found = grown
        readers.local[file] = found
    return readers


def cfg_test_blocks(lexed) -> list[tuple[int, int]]:
    """Line spans of `if cfg!(test) { ... }` blocks: they run only in test builds."""
    tokens, spans = lexed.tokens, []
    for index in range(len(tokens)):
        if not lexed.is_ident(index, "if"):
            continue
        cursor = lexed.next_code(index + 1)
        words = []
        for _ in range(5):  # cfg ! ( test )
            if cursor >= len(tokens):
                break
            words.append(lexed.tok(cursor))
            cursor = lexed.next_code(cursor + 1)
        if words == ["cfg", "!", "(", "test", ")"] and lexed.is_punct(cursor, "{"):
            spans.append((lexed.line(tokens[index].start), lexed.line(tokens[lexed.match[cursor]].end)))
    return spans


def fn_body(lexed, item) -> tuple[str, str]:
    """(doc lines, signature and body) of a fn item."""
    text = lexed.text[item.start:item.end]
    signature = re.search(rf"\bfn\s+{re.escape(item.name)}\b", text)
    head = text[: signature.start()] if signature else ""
    docs = "\n".join(line for line in head.splitlines() if line.lstrip().startswith("///"))
    return docs, text[signature.start():] if signature else text


def source_tests(root: Path) -> tuple[dict[str, dict], dict[str, list[tuple[int, int]]]]:
    """Lib test id -> {file, line, tags, reads_files}, and per file the line
    ranges that never build into production: files reached only through a
    test-only module, and test-only items (impl members included)."""
    source = rst.DirSource(root)
    tree = rst.crate_tree(source, CRATE)
    tests: dict[str, dict] = {}
    test_ranges: dict[str, list[tuple[int, int]]] = {}
    found: list[tuple[str, tuple, object, object]] = []  # (path, module, lexed, item) of every test fn
    helpers: list[tuple[str, str, int, str, str | None]] = []  # (file, name, line, body, impl type) of every non-test fn

    def walk(path, lexed, items, module, owner=None) -> None:
        for item in items:
            if test_only(item.attrs):
                test_ranges.setdefault(path, []).append((lexed.line(item.start), lexed.line(item.end)))
            if item.kind == "mod" and item.members is not None:
                walk(path, lexed, item.members, module + (item.name,))
            elif item.kind == "impl" and item.members is not None:
                walk(path, lexed, item.members, module, impl_type(item.name))
            elif item.kind == "fn":
                if any(rst.is_test_attr(attr) for attr in item.attrs):
                    if module[0] == "crate":
                        found.append((path, module, lexed, item))
                else:
                    helpers.append((path, item.name, lexed.line(item.lead), fn_body(lexed, item)[1], owner))

    for path, contexts in sorted(tree.contexts.items()):
        lexed = source.lexed(path)
        if contexts and all(test_only(context.chain) for context in contexts):
            test_ranges.setdefault(path, []).append((1, lexed.line(len(lexed.text))))
        test_ranges.setdefault(path, []).extend(test_only_spans(lexed) + cfg_test_blocks(lexed))
        for context in contexts:
            walk(path, lexed, lexed.items, context.module)
    def in_test(path: str, line: int) -> bool:
        return any(lo <= line <= hi for lo, hi in test_ranges.get(path, []))

    readers = file_readers([(f, n, in_test(f, line), b, o) for f, n, line, b, o in helpers])
    for path, module, lexed, item in found:
        docs, body = fn_body(lexed, item)
        calls_reader = readers.called_from(path, body)
        tests["::".join(module[1:] + (item.name,))] = {
            "file": path,
            "line": lexed.line(item.lead),
            "tags": sorted(set(TAGS.findall(docs))),
            "reads_files": bool(READS_FILES.search(body)) or calls_reader,
        }
    return tests, test_ranges


def money_fixture_names(root: Path) -> set[str]:
    """NATIVE_FIXTURES and HEAD_ONLY_FIXTURES from scripts/money_equivalence.py, read without importing it."""
    tree = ast.parse((root / "scripts/money_equivalence.py").read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id in ("NATIVE_FIXTURES", "HEAD_ONLY_FIXTURES") for t in node.targets
        ):
            names |= {n.value for n in ast.walk(node.value) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    if not names:
        raise SystemExit("no money_equivalence fixture names found")
    return names


def require_pass_names(root: Path) -> set[str]:
    names: set[str] = set()
    for workflow in (root / ".github/workflows").glob("*.yml"):
        for line in workflow.read_text(encoding="utf-8").splitlines():
            if not line.lstrip().startswith("#"):
                names |= set(re.findall(r"--require-pass[ =]+([A-Za-z0-9_:]+)", line))
    return names


def read_core(path: Path | None) -> list[str]:
    if path is None or not path.exists():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    return [line.split("\t", 1)[0].strip() for line in lines if line.strip() and not line.startswith("#")]


def protection(test_id: str, info: dict, *, required, fixtures, core, oracles) -> list[str]:
    reasons = [f"tag:{tag}" for tag in info["tags"] if tag in PROTECTED_TAGS]
    # The money suites and oracle modules. The runner also never retries the
    # whole snapshots and snapshot_sync trees; that is a retry rule, not a
    # reason to keep a test, so those two broad entries do not protect here.
    if runner.never_retry(test_id, required, (runner.NEVER_RETRY_MODULES - BROAD_MODULES) | oracles):
        reasons.append("money_suite")
    if test_id in required:
        reasons.append("require_pass")
    if any(name in test_id for name in fixtures):
        reasons.append("money_equivalence")
    if any(test_id == entry or test_id.startswith(entry.rstrip(":") + "::") for entry in core):
        reasons.append("core")
    if info["reads_files"]:
        reasons.append("reads_files")
    return reasons


def cmd_inventory(args) -> int:
    root = repo_root()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    plain, cov = lib_test_binary(Path(args.plain)), lib_test_binary(Path(args.cov))
    listed = runner.listed_tests(runner.capture([plain, "--list", "--format", "terse"]))
    selected = [name for name in listed if name.startswith(args.filter)]
    tests, test_ranges = source_tests(root)
    serial = runner.serial_test_functions(root / CRATE / "src")
    kw = {
        "required": require_pass_names(root),
        "fixtures": money_fixture_names(root),
        "core": read_core(Path(args.core) if args.core else None),
        "oracles": runner.oracle_modules(root / "crates"),
    }
    rows, unmapped = [], []
    for name in selected:
        info = tests.get(name)
        if info is None:
            # Macro-generated: libtest runs it, the source scan cannot place it.
            # Without a file filter it stays in as a protected survivor of its own
            # group (never a witness for a mapped file). With a file filter its
            # file is unknown, so it is left out and reported.
            unmapped.append(name)
            if not args.file:
                info = {"file": "<unmapped>", "line": 0, "tags": [], "reads_files": False}
                rows.append({"id": name, **info, "serial": False, "protected": ["unmapped"]})
            continue
        if args.file and info["file"] != args.file:
            continue
        rows.append({
            "id": name,
            **info,
            "serial": name.rsplit("::", 1)[-1] in serial,
            "protected": protection(name, info, **kw),
        })
    if unmapped:
        where = "left out: their file is unknown" if args.file else "kept as protected"
        print(f"note: {len(unmapped)} selected tests have no source item (macro-generated), {where}: {unmapped[:5]}")
    (out / "unmapped.json").write_text(json.dumps({"file_filter": args.file, "names": unmapped}), encoding="utf-8")
    if not rows:
        raise SystemExit(f"no tests selected by filter {args.filter!r} and file {args.file!r}")
    write_jsonl(out / "inventory.jsonl", rows)
    (out / "binaries.json").write_text(json.dumps({"plain": plain, "cov": cov}), encoding="utf-8")
    (out / "test_ranges.json").write_text(json.dumps(test_ranges), encoding="utf-8")
    print(f"selected {len(rows)} tests ({sum(r['serial'] for r in rows)} serial, "
          f"{sum(bool(r['protected']) for r in rows)} protected)")
    return 0


# ------------------------------------------------------------------------ run


def llvm_tool(name: str) -> str:
    sysroot = subprocess.run(["rustc", "--print", "sysroot"], check=True, capture_output=True, text=True).stdout.strip()
    host = re.search(r"^host: (\S+)$", subprocess.run(["rustc", "-vV"], check=True, capture_output=True, text=True).stdout, re.MULTILINE)
    return str(Path(sysroot) / "lib/rustlib" / host.group(1) / "bin" / name)


def test_env() -> dict[str, str]:
    """The environment `cargo test` gives a lib test, including .cargo/config.toml [env]."""
    env = dict(os.environ)
    env["CARGO_MANIFEST_DIR"] = str(repo_root() / CRATE)
    config = repo_root() / ".cargo/config.toml"
    if config.exists():
        import tomllib

        for key, value in tomllib.loads(config.read_text(encoding="utf-8")).get("env", {}).items():
            env.setdefault(key, value if isinstance(value, str) else str(value.get("value", "")))
    return env


def passed(output: str, name: str) -> bool:
    return f"test {name} ... ok" in output and "1 passed" in output


def lcov_lines(text: str, root: str, test_ranges: dict[str, list[tuple[int, int]]]) -> dict[str, set[int]]:
    """Covered production lines per repo-relative file from an LCOV export."""
    covered: dict[str, set[int]] = {}
    current = None
    for line in text.splitlines():
        if line.startswith("SF:"):
            path = line[3:]
            current = os.path.relpath(path, root) if path.startswith(root) else None
        elif line.startswith("DA:") and current:
            number, count = line[3:].split(",")[:2]
            if int(count) > 0:
                covered.setdefault(current, set()).add(int(number))
    for path, ranges in test_ranges.items():
        lines = covered.get(path)
        if lines:
            lines.difference_update(n for lo, hi in ranges for n in range(lo, hi + 1))
    return {path: lines for path, lines in covered.items() if lines}


def as_ranges(lines: set[int]) -> list[list[int]]:
    ranges: list[list[int]] = []
    for number in sorted(lines):
        if ranges and ranges[-1][1] == number - 1:
            ranges[-1][1] = number
        else:
            ranges.append([number, number])
    return ranges


def from_ranges(ranges: dict[str, list[list[int]]]) -> dict[str, set[int]]:
    return {path: {n for lo, hi in spans for n in range(lo, hi + 1)} for path, spans in ranges.items()}


def coverage_run(binary: str, name: str, env: dict[str, str], cwd: str, tools: tuple[str, str],
                 test_ranges, timeout: float) -> tuple[bool, dict[str, set[int]], int]:
    profdata, cov = tools
    with tempfile.TemporaryDirectory() as work:
        run_env = dict(env, LLVM_PROFILE_FILE=f"{work}/%p-%m.profraw")
        args = [binary, "--exact", name, "--test-threads=1"] if name else [binary, "--exact", "no_such_test_xyz"]
        done = subprocess.run(args, env=run_env, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False)
        profiles = sorted(Path(work).glob("*.profraw"))
        ok = (passed(done.stdout, name) if name else done.returncode == 0) and bool(profiles)
        if not profiles:
            return False, {}, 0
        subprocess.run([profdata, "merge", "-sparse", *map(str, profiles), "-o", f"{work}/t.profdata"], check=True)
        export = subprocess.run(
            [cov, "export", "-format=lcov", f"-instr-profile={work}/t.profdata", binary,
             f"-ignore-filename-regex={IGNORE_FILES}"],
            check=True, capture_output=True, text=True,
        )
        return ok, lcov_lines(export.stdout, str(repo_root()) + "/", test_ranges), len(profiles)


def measure(row: dict, binaries: dict, env, cwd, tools, test_ranges, baseline, args) -> dict:
    name = row["id"]
    start = time.monotonic()
    try:
        plain = subprocess.run([binaries["plain"], "--exact", name, "--test-threads=1"], env=env, cwd=cwd,
                               capture_output=True, text=True, timeout=args.timeout, check=False)
        wall_ms = int((time.monotonic() - start) * 1000)
        plain_ok = passed(plain.stdout, name)
        runs = [coverage_run(binaries["cov"], name, env, cwd, tools, test_ranges, args.timeout)
                for _ in range(args.repeat)]
    except subprocess.TimeoutExpired:
        return {"id": name, "status": "timeout"}
    lines = [r[1] for r in runs]
    status = "measured"
    if not plain_ok or not all(r[0] for r in runs):
        status = "failed"
    elif any(other != lines[0] for other in lines[1:]):
        status = "unstable"
    covered = {path: spans - baseline.get(path, set()) for path, spans in lines[0].items()}
    covered = {path: spans for path, spans in covered.items() if spans}
    return {
        "id": name,
        "status": status,
        "wall_ms": wall_ms,
        "profiles": min(r[2] for r in runs),
        "prod_lines": sum(map(len, covered.values())),
        "lines": {path: as_ranges(spans) for path, spans in covered.items()},
    }


def cmd_run(args) -> int:
    data, out = Path(args.input), Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    rows = runner.shard_of(read_jsonl(data / "inventory.jsonl"), args.shard)
    binaries = json.loads((data / "binaries.json").read_text(encoding="utf-8"))
    test_ranges = json.loads((data / "test_ranges.json").read_text(encoding="utf-8"))
    env, cwd = test_env(), str(repo_root() / CRATE)
    tools = (llvm_tool("llvm-profdata"), llvm_tool("llvm-cov"))
    _, baseline, _ = coverage_run(binaries["cov"], "", env, cwd, tools, test_ranges, args.timeout)
    def job(row: dict) -> dict:
        return measure(row, binaries, env, cwd, tools, test_ranges, baseline, args)

    serial = [row for row in rows if row["serial"]]
    parallel = [row for row in rows if not row["serial"]]
    with ThreadPoolExecutor(max_workers=1) as one, ThreadPoolExecutor(max_workers=args.lanes) as many:
        futures = [one.submit(job, row) for row in serial] + [many.submit(job, row) for row in parallel]
        results = [future.result() for future in futures]
    write_jsonl(out / f"measure-{args.shard[0]}.jsonl", results)
    counts: dict[str, int] = {}
    for result in results:
        counts[result["status"]] = counts.get(result["status"], 0) + 1
    print(f"shard {args.shard[0]}/{args.shard[1]}: {counts}")
    return 0


# -------------------------------------------------------------------- analyze


def cmd_analyze(args) -> int:
    data = Path(args.input)
    inventory = {row["id"]: row for row in read_jsonl(data / "inventory.jsonl")}
    measured = {}
    for path in sorted(Path(args.measure).glob("measure-*.jsonl")):
        measured.update({row["id"]: row for row in read_jsonl(path)})
    by_file: dict[str, list[str]] = {}
    for test_id, row in inventory.items():
        by_file.setdefault(row["file"], []).append(test_id)
    decisions: dict[str, dict] = {}
    for path, ids in sorted(by_file.items()):
        # Only a test that passed every run with the same lines twice is a
        # witness: a failed or unstable run's lines prove nothing.
        reliable = [i for i in ids if measured.get(i, {}).get("status") == "measured"]
        lines = {i: from_ranges(measured[i].get("lines", {})) for i in reliable}
        holders: dict[tuple[str, int], set[str]] = {}
        for test_id, covered in lines.items():
            for file, numbers in covered.items():
                for number in numbers:
                    holders.setdefault((file, number), set()).add(test_id)
        survivors = set(ids)
        order = sorted(ids, key=lambda i: (-measured.get(i, {}).get("wall_ms", 0), i))
        for test_id in order:
            row, result = inventory[test_id], measured.get(test_id, {})
            reason = None
            if row["protected"]:
                reason = "protected:" + ",".join(row["protected"])
            elif result.get("status") != "measured":
                reason = "unmeasured:" + result.get("status", "missing")
            elif result.get("prod_lines", 0) < args.min_lines:
                reason = "few_lines"
            else:
                keys = [(file, n) for file, numbers in lines[test_id].items() for n in numbers]
                unique = [key for key in keys if not (holders[key] & survivors) - {test_id}]
                if unique:
                    reason = f"unique_lines:{len(unique)}"
            if reason is None:
                survivors.discard(test_id)
            decisions[test_id] = {"cut": reason is None, "reason": reason or "covered_by_survivors"}
    with open(args.out, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["id", "file", "line", "tags", "protected", "serial", "status", "wall_ms",
                         "prod_lines", "round1_cut", "reason"])
        for test_id, row in sorted(inventory.items()):
            result = measured.get(test_id, {})
            writer.writerow([test_id, row["file"], row["line"], " ".join(row["tags"]), " ".join(row["protected"]),
                             row["serial"], result.get("status", "missing"), result.get("wall_ms", ""),
                             result.get("prod_lines", ""), decisions[test_id]["cut"], decisions[test_id]["reason"]])
    cuts = sorted(i for i, d in decisions.items() if d["cut"])
    statuses: dict[str, int] = {}
    for result in measured.values():
        statuses[result["status"]] = statuses.get(result["status"], 0) + 1
    wall = sorted(r["wall_ms"] for r in measured.values() if "wall_ms" in r)
    summary = [
        "## Test value, round 1",
        "",
        (
            f"Tests: {len(inventory)}; statuses: {statuses}; protected: "
            f"{sum(bool(r['protected']) for r in inventory.values())}; round-1 candidates: {len(cuts)}."
        ),
        f"Wall ms p50/max: {wall[len(wall) // 2] if wall else '-'} / {wall[-1] if wall else '-'}.",
        unmapped_note(data),
        "",
        "| Candidate | File | Wall ms | Prod lines |",
        "|---|---|---:|---:|",
        *[f"| `{i}` | {inventory[i]['file']} | {measured[i]['wall_ms']} | {measured[i]['prod_lines']} |" for i in cuts],
    ]
    Path(args.summary).write_text("\n".join(summary) + "\n", encoding="utf-8")
    # The production file the candidates cover most: where the mutation sample goes.
    weight: dict[str, int] = {}
    for test_id in cuts:
        for file, spans in measured[test_id]["lines"].items():
            if file.startswith(f"{CRATE}/src/"):  # the mutation job mutates ottto-service only
                weight[file] = weight.get(file, 0) + sum(hi - lo + 1 for lo, hi in spans)
    top = max(sorted(weight), key=weight.get) if weight else ""
    Path(args.out).with_name("top_file.txt").write_text(top, encoding="utf-8")
    Path(args.out).with_name("cuts.txt").write_text(str(len(cuts)), encoding="utf-8")
    print("\n".join(summary[:4]))
    return 0


def unmapped_note(data: Path) -> str:
    path = data / "unmapped.json"
    found = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"names": []}
    if not found["names"]:
        return "Scope: every selected test is mapped to its source file."
    how = "left out (file filter set, file unknown)" if found.get("file_filter") else "kept as protected"
    return f"Scope: {len(found['names'])} macro-generated tests matched the filter and were {how}."


def value_rows(path: str) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


# --------------------------------------------------------------------- replay


def cmd_replay(args) -> int:
    """Only tests that passed on the intact head count. A survivor whose result
    line is FAILED catches the reverted fix; ignored, missing or crashed results
    are listed but never count as a catch."""
    rows = [row for row in value_rows(args.value) if row["status"] == "measured"]
    binary = lib_test_binary(Path(args.build))
    env, cwd = test_env(), str(repo_root() / CRATE)
    seen: dict[str, dict[str, list[str]]] = {"survivor": {}, "candidate": {}}
    for row in rows:
        done = subprocess.run([binary, "--exact", row["id"], "--test-threads=1"], env=env, cwd=cwd,
                              capture_output=True, text=True, timeout=args.timeout, check=False)
        result = libtest_log.results(done.stdout.splitlines()).get(row["id"])
        outcome = {"ok": "ok", "FAILED": "failed", "ignored": "ignored"}.get(result or "", "missing")
        if outcome == "failed" and not (done.returncode == 101 and ONE_FAILED.search(done.stdout)):
            outcome = "crashed"  # a FAILED line without libtest's closing one-failure summary
        elif outcome == "missing" and done.returncode not in (0, 101):
            outcome = "crashed"
        side = "candidate" if row["round1_cut"] == "True" else "survivor"
        seen[side].setdefault(outcome, []).append(row["id"])
    survivor_failed = seen["survivor"].get("failed", [])
    candidate_failed = seen["candidate"].get("failed", [])
    if survivor_failed:
        verdict, status = "CAUGHT by survivors", 0
    elif candidate_failed:
        verdict, status = "NOT caught by survivors (only candidates fail)", 1
    else:
        verdict, status = "INCONCLUSIVE: the revert made no intact-passing test fail", 2
    lines = ["## Regression replay", "", f"Result: {verdict}."]
    for side in ("survivor", "candidate"):
        for outcome, names in sorted(seen[side].items()):
            if outcome != "ok":
                lines += [f"- {side} {outcome}: `{name}`" for name in names]
    Path(args.summary).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return status


# -------------------------------------------------------------------- mutants


def mutant_name(mutant: dict) -> str:
    """cargo-mutants' own name for a mutant (what --re matches)."""
    name = mutant.get("name")
    if not name:
        raise SystemExit(f"mutant without a name field: {json.dumps(mutant)[:200]}")
    return name


def repo_path(file: str) -> str:
    """cargo-mutants reports files from the workspace root or from the package; use repo paths."""
    return file if file.startswith("crates/") else f"{CRATE}/{file}"


def cmd_mutants_plan(args) -> int:
    rows = value_rows(args.value)
    cuts = [row["id"] for row in rows if row["round1_cut"] == "True"]
    # Survivors that passed on the intact head, so the after-baseline can pass.
    survivors = [row["id"] for row in rows if row["round1_cut"] != "True" and row["status"] == "measured"]
    covered: dict[str, set[int]] = {}
    for path in sorted(Path(args.measure).glob("measure-*.jsonl")):
        for result in read_jsonl(path):
            if result["id"] in cuts:
                for file, numbers in from_ranges(result.get("lines", {})).items():
                    covered.setdefault(file, set()).update(numbers)
    mutants = json.loads(Path(args.list).read_text(encoding="utf-8"))
    picked = []
    for mutant in mutants:
        line = mutant.get("span", {}).get("start", {}).get("line")
        if line in covered.get(repo_path(mutant.get("file", "")), set()):
            picked.append(mutant_name(mutant))
    picked = list(dict.fromkeys(picked))[: args.limit]
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "planned.json").write_text(json.dumps(picked), encoding="utf-8")
    (out / "mutants.re").write_text("|".join(f"^{re.escape(name)}$" for name in picked), encoding="utf-8")
    (out / "cut_tests.txt").write_text(" ".join(cuts), encoding="utf-8")
    (out / "survivor_tests.txt").write_text(" ".join(survivors), encoding="utf-8")
    print(f"picked {len(picked)} mutants on {sum(map(len, covered.values()))} candidate-covered lines")
    return 0


def outcome_map(outcomes: Path) -> tuple[str | None, dict[str, str]]:
    """(baseline summary, mutant name -> summary) from a cargo-mutants outcomes.json."""
    data = json.loads(outcomes.read_text(encoding="utf-8"))
    baseline, mutants = None, {}
    for outcome in data.get("outcomes", []):
        scenario = outcome.get("scenario")
        if scenario == "Baseline":
            baseline = outcome.get("summary")
        elif isinstance(scenario, dict) and "Mutant" in scenario:
            mutants[mutant_name(scenario["Mutant"])] = outcome.get("summary", "")
    return baseline, mutants


def cmd_mutants_compare(args) -> int:
    planned = json.loads(Path(args.planned).read_text(encoding="utf-8"))
    problems = []
    arms = {}
    for label, path in (("candidates", args.before), ("survivors", args.after)):
        if not Path(path).exists():
            problems.append(f"{label}: no outcomes.json")
            continue
        baseline, mutants = outcome_map(Path(path))
        if baseline != "Success":
            problems.append(f"{label}: baseline {baseline or 'missing'}")
        missing = [name for name in planned if name not in mutants]
        if missing:
            problems.append(f"{label}: {len(missing)} planned mutants have no outcome")
        arms[label] = mutants
    lines = ["## Mutation sample", "", f"Planned mutants: {len(planned)}."]
    if problems:
        lines += ["Result: INCOMPLETE, no comparison.", *[f"- {problem}" for problem in problems]]
        status = 2
    else:
        before = {n for n, summary in arms["candidates"].items() if summary == "CaughtMutant" and n in planned}
        after = {n for n, summary in arms["survivors"].items() if summary == "CaughtMutant" and n in planned}
        lost = sorted(before - after)
        lines += [
            (
                f"Caught by candidates alone: {len(before)}; caught by survivors: {len(after)}; "
                f"caught then missed: {len(lost)}."
            ),
            *[f"- missed after the cut: `{name}`" for name in lost],
        ]
        status = 1 if lost else 0
    Path(args.summary).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return status


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("inventory")
    p.add_argument("--plain", required=True)
    p.add_argument("--cov", required=True)
    p.add_argument("--filter", default="")
    p.add_argument("--file", default="")
    p.add_argument("--core")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_inventory)
    p = sub.add_parser("run")
    p.add_argument("--in", dest="input", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--shard", type=runner.parse_shard, default=(1, 1))
    p.add_argument("--lanes", type=int, default=3)
    p.add_argument("--repeat", type=int, default=2)
    p.add_argument("--timeout", type=float, default=600)
    p.set_defaults(func=cmd_run)
    p = sub.add_parser("analyze")
    p.add_argument("--in", dest="input", required=True)
    p.add_argument("--measure", required=True)
    p.add_argument("--min-lines", type=int, default=20)
    p.add_argument("--out", required=True)
    p.add_argument("--summary", required=True)
    p.set_defaults(func=cmd_analyze)
    p = sub.add_parser("replay")
    p.add_argument("--value", required=True)
    p.add_argument("--build", required=True)
    p.add_argument("--timeout", type=float, default=600)
    p.add_argument("--summary", required=True)
    p.set_defaults(func=cmd_replay)
    p = sub.add_parser("mutants-plan")
    p.add_argument("--value", required=True)
    p.add_argument("--measure", required=True)
    p.add_argument("--list", required=True)
    p.add_argument("--limit", type=int, default=30)
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_mutants_plan)
    p = sub.add_parser("mutants-compare")
    p.add_argument("--planned", required=True)
    p.add_argument("--before", required=True)
    p.add_argument("--after", required=True)
    p.add_argument("--summary", required=True)
    p.set_defaults(func=cmd_mutants_compare)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

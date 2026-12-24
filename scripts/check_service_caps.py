#!/usr/bin/env python3
"""Require PR authors to disclose new service limits for boundary review.

No size, count, byte or entry limit may refuse, drop or hold data. Only pacing,
wire, safety and display bounds are allowed, apart from the entries in
DROP_EXCEPTIONS. Name each one and explain what happens at the boundary so a
reviewer can check it. Use nonlimit for a match that isn't a bound. This is a
diff heuristic, not a proof of data retention.

DROP_EXCEPTIONS is the only way to pass with a limit that drops data. Add an
entry only with the owner's yes for that one limit, in a pull request of its
own: the check reads the list from the base commit, so a change can't list its
own limit. An entry holds for one const at one value. Outside test files
the name may appear in its own file only, never in an import or behind a path,
and that file may import nothing with "*", so it can't mean another limit. An entry must name the service log line that says
the drop happened.
"""
from __future__ import annotations

import argparse
import ast
import os
import re
from bisect import bisect_left
from collections import Counter
from contextlib import closing
from datetime import date
from pathlib import Path

import rust_source_tree as rust
from check_source_layout import CRATE, SCOPE_DIR, is_test_file

# A context window's name lists and file names are not limits.
NAME = re.compile(r"MAX|LIMIT|BUDGET|WINDOW(?!\w*_(?:BUILTINS|NAME)$)|TRUNCAT|(?:^|_)CAP(?:_|$)")
SQL = re.compile(r"\bLIMIT\s+([0-9]+)\b", re.I)
ROW = re.compile(r"Caps:\s+(\S+)\s*\|\s*(pacing|wire|safety|display|nonlimit|drops)\s*\|\s*(\S.*)")

SELF = "scripts/check_service_caps.py"
# "<path>::<CONSTANT>": {
#     "value": the constant's decimal number, as written,
#     "drops": one sentence on what is left out,
#     "log": the service log line that says so,
#     "date": the day of the owner's yes, YYYY-MM-DD,
# }
DROP_EXCEPTIONS = {}
EXCEPTION_KEY = re.compile(rf"{re.escape(SCOPE_DIR)}/\S+\.rs::[A-Z][A-Z0-9_]*")
# Numbers only: another constant's name could change its value unseen.
NUMBER = r"[0-9][0-9_]*(?:[ui](?:size|8|16|32|64|128))?"
EXCEPTION_FIELDS = {"value": rf"{NUMBER}(?:\s*[*+]\s*{NUMBER})*", "drops": r".*\S.*", "log": r".*\S.*",
                    "date": r"\d{4}-\d{2}-\d{2}"}


class BadExceptions(Exception):
    """The list of exceptions can't be read or an entry is incomplete."""


def drop_exceptions(repo, rev):
    """Read the list as data from one commit, never from the running script."""
    if not rust.git(repo, "ls-tree", "--name-only", rev, "--", SELF).strip():
        return {}
    try:
        tree = ast.parse(rust.git(repo, "show", f"{rev}:{SELF}"))
        named = [node for node in ast.walk(tree) if isinstance(node, ast.Name) and node.id == "DROP_EXCEPTIONS"]
        if not named:
            return {}
        # Any other way of writing the list would be skipped, not checked.
        [value] = [node.value for node in tree.body if isinstance(node, ast.Assign) and node.targets == named]
        entries = ast.literal_eval(value)
        # Python would keep only the last of two equal keys.
        for node in ast.walk(value):
            if isinstance(node, ast.Dict) and len(node.keys) != len({key.value for key in node.keys}):
                raise ValueError
    except (SyntaxError, ValueError, TypeError, AttributeError):
        entries = None
    if not isinstance(entries, dict):
        raise BadExceptions("DROP_EXCEPTIONS is not a single plain dictionary with unique keys.")
    for key, entry in entries.items():
        if not isinstance(key, str) or not EXCEPTION_KEY.fullmatch(key):
            raise BadExceptions(f"{key}: use the constant's full path, <path>::<CONSTANT>.")
        if not isinstance(entry, dict) or entry.keys() != EXCEPTION_FIELDS.keys():
            raise BadExceptions(f"{key}: give exactly {', '.join(EXCEPTION_FIELDS)}.")
        for field, form in EXCEPTION_FIELDS.items():
            if not isinstance(entry[field], str) or not re.fullmatch(form, entry[field]):
                raise BadExceptions(f"{key}: \"{field}\" is empty or malformed.")
        try:
            date.fromisoformat(entry["date"])
        except ValueError:
            raise BadExceptions(f"{key}: \"date\" is empty or malformed.") from None
    return entries


def one_meaning(repo, rev, path, name):
    """Outside test files the name is in this file only: one const, never imported, renamed or qualified."""
    files = [match.partition(":")[2] for match in
             rust.git(repo, "grep", "-l", "-w", "-F", name, rev, "--", "*.rs").splitlines()]
    if [file for file in files if not is_test_file(file)] != [path]:
        return False
    consts, last, before, importing = 0, None, None, False
    with closing(rust.GitSource(repo, rev)) as source:
        lex = source.lexed(path)
    i = lex.next_code(0)
    while i < len(lex.tokens):
        word = lex.tok(i).removeprefix("r#")
        importing = word == "use" or (importing and word != ";")
        if importing and word == "*":
            return False
        if word == name:
            if importing or last == before == ":" or before in ("static", "mut", "as"):
                return False
            consts += before == "const"
        last, before, i = before, word, lex.next_code(i + 1)
    return consts == 1


class Modules(rust.GitSource):
    """Follow module attributes only down paths leading to changed files."""

    def __init__(self, repo, rev, paths):
        super().__init__(repo, rev)
        self.relevant = {f"{SCOPE_DIR}/lib.rs", f"{SCOPE_DIR}/main.rs", *paths}
        for path in paths:
            for parent in Path(path).parents:
                if str(parent) == SCOPE_DIR:
                    break
                self.relevant.update((f"{parent}.rs", f"{parent}/mod.rs"))
        self.tree = rust.crate_tree(self, CRATE)

    def exists(self, path):
        return path in self.relevant and super().exists(path)

    def production(self, path):
        contexts = self.tree.contexts.get(path, [])
        return self.exists(path) and not (contexts and all(rust.test_only(c.chain) for c in contexts))


def code(lex, items):
    """Keep significant tokens, excluding test items and import-only mentions."""
    if any(item.kind == "inner-attr" and rust.test_only([item.name.replace("#!", "#")]) for item in items):
        return
    for item in items:
        if item.kind == "use" or rust.test_only(item.attrs) or any(map(rust.is_test_attr, item.attrs)):
            continue
        if item.members is not None:
            if item.kind != "mod" or item.name != "tests":
                yield from code(lex, item.members)
            continue
        i = lex.next_code(item.first_token)
        while i <= item.last_token:
            yield i
            i = lex.next_code(i + 1)


def initializer(words, i):
    """Compare values as token sequences, including multiline and block expressions."""
    depth = 0
    start = None
    for j in range(i + 1, len(words)):
        word = words[j]
        if not depth and word == ";":
            return tuple(words[start:j]) if start else (), j
        if not depth and word == "=" and start is None:
            start = j + 1
        depth += (word in rust.OPEN) - (word in rust.CLOSE)
    return (), i


def sites(lex):
    lines = lex.text.split("\n")
    indices = list(code(lex, lex.items))
    words = [lex.tok(i) for i in indices]

    def line(i):
        return lex.line(lex.tokens[indices[i]].start)

    def consumer(method, start, end):
        return method, tuple(part.strip() for part in lines[start-1:end])

    for i, index in enumerate(indices):
        token, word = lex.tokens[index], words[i]
        if token.kind == "str":
            for match in SQL.finditer(word):
                if match[1].lstrip("0") not in ("", "1"):
                    start = lex.line(token.start + match.start())
                    end = lex.line(token.start + match.start(1))
                    yield match[1], consumer("LIMIT", start, end), start, end
        elif word == "(" and i >= 2 and words[i-2] == "." and words[i-1] in ("take", "truncate"):
            close = bisect_left(indices, lex.match[index])
            arg = indices[i+1:close]
            if any(lex.tokens[j].kind == "num" for j in arg) and all(
                lex.tokens[j].kind in ("num", "punct") or (lex.is_ident(j) and lex.tok(j).isupper())
                for j in arg
            ):
                key = "".join(words[i+1:close]).removesuffix(",")
                start, end = line(i-2), lex.line(lex.tokens[lex.match[index]].start)
                yield key, consumer(words[i-1], start, end), start, end
        elif token.kind == "ident" and word.isupper() and NAME.search(word):
            if i and (words[i-1] in ("const", "static") or words[i-2:i] == ["static", "mut"]):
                value, end = initializer(words, i)
                yield word, ("declaration", value), line(i), line(end)
            elif not (word == "MAX" and i >= 3 and words[i-2:i] == [":", ":"]
                      and re.fullmatch(r"[uif](?:size|\d+)", words[i-3])):
                yield word, consumer("use", line(i), line(i)), line(i), line(i)


def added_lines(repo, before, after):
    diff = rust.git(repo, "diff", "--no-color", "--no-ext-diff", "-U0", before, after)
    for start, count in re.findall(r"^@@ -[\d,]+ \+(\d+)(?:,(\d+))? @@", diff, re.M):
        yield from range(int(start), int(start) + int(count or 1))


def signals(repo, base, head):
    # Treat renames as deletion plus addition, just like a split across files.
    paths = [p for p in rust.changed_files(repo, base, head)
             if p.startswith(SCOPE_DIR + "/") and p.endswith(".rs") and not is_test_file(p)]
    if not paths:
        return {}
    removed = Counter()
    declared = {}
    candidates = []
    with closing(Modules(repo, base, paths)) as old, closing(Modules(repo, head, paths)) as new:
        for path in paths:
            before = old.production(path)
            if before:
                removed.update((name, kind) for name, kind, *_ in sites(old.lexed(path)))
            if not new.production(path):
                continue
            changed = set(added_lines(repo, f"{base}:{path}", f"{head}:{path}")) if before else None
            # Reserve unchanged occurrences before matching moves anywhere in the crate.
            for name, kind, start, end in sites(new.lexed(path)):
                if kind[0] == "declaration":
                    declared.setdefault(f"{path}::{name}", set()).add("".join(kind[1]))
                if changed is None or not changed.isdisjoint(range(start, end + 1)):
                    candidates.append((path, start, name, kind))
                else:
                    removed[name, kind] -= 1
    found = {}
    for path, start, name, kind in candidates:
        if removed[name, kind] > 0:
            removed[name, kind] -= 1
        else:
            key = f"{path}::{name}"
            found.setdefault(key, (path, start, name, declared.get(key, set())))
    return found


def usable(repo, rev, found, exceptions):
    """The listed constants that have the listed value and mean one thing."""
    return {key for key, entry in exceptions.items() if key in found
            and found[key][3] == {re.sub(r"\s", "", entry["value"])}
            and one_meaning(repo, rev, found[key][0], found[key][2])}


def check(found, event, body, excepted):
    if event != "pull_request":
        for path, line, name, _ in found.values():
            print(f"{path}:{line}: {name}")
        return 0
    rows = set()
    failed = False
    visible = re.sub(r"<!--.*?(?:-->|\Z)", "", body, flags=re.S)
    for line in visible.splitlines():
        if not line.startswith("Caps:"):
            continue
        if line.strip() == "Caps: none new" and not found:
            continue
        match = ROW.fullmatch(line)
        drops = re.match(r"Caps:\s+(\S+)\s*\|\s*drops\s*(?:\||$)", line)
        if drops and drops[1] not in excepted:
            print(f"{drops[1]}: a limit that refuses, drops or holds data needs the owner's explicit approval. "
                  f"It passes only with an entry for this constant and value in DROP_EXCEPTIONS in {SELF} "
                  "on the base commit, and only if no Rust file but the constant's own and test files has the name, "
                  "and its own file has it without an import or a path and has no \"*\" import.")
            failed = True
        elif not match or match[1] not in found or match[1] in rows:
            failed = True
        else:
            rows.add(match[1])
    for key in sorted(found.keys() - rows):
        path, line, name, _ = found[key]
        print(f"{path}:{line}: {name}")
        failed = True
    if failed:
        print("Use one Caps: <path>::<symbol-or-literal> | pacing|wire|safety|display|nonlimit | "
              "<what happens at the boundary> line per match. Use none new only with no matches. "
              "Use drops only for a limit listed in DROP_EXCEPTIONS.")
    return int(failed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", default="HEAD")
    args = parser.parse_args()
    event = os.getenv("GITHUB_EVENT_NAME")
    repo = Path.cwd()
    excepted = set()
    try:
        found = signals(repo, args.base, args.head)
        if event == "pull_request":
            drop_exceptions(repo, args.head)
            excepted = usable(repo, args.head, found, drop_exceptions(repo, args.base))
    except rust.SourceError:
        print("Could not inspect the service diff.")
        return int(event == "pull_request")
    except BadExceptions as error:
        print(error)
        return 1
    return check(found, event, os.getenv("MOVE_ONLY_PR_BODY", ""), excepted)


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Require PR authors to disclose new service limits for boundary review.

No size, count, byte or entry limit may refuse, drop or hold data. Only pacing,
wire, safety and display bounds are allowed. Name each one and explain what
happens at the boundary so a reviewer can check it. Use nonlimit for a match
that isn't a bound. This is a diff heuristic, not a proof of data retention.
"""
from __future__ import annotations

import argparse
import os
import re
from bisect import bisect_left
from collections import Counter
from contextlib import closing
from pathlib import Path

import rust_source_tree as rust
from check_source_layout import CRATE, SCOPE_DIR, is_test_file

# A context window's name lists and file names are not limits.
NAME = re.compile(r"MAX|LIMIT|BUDGET|WINDOW(?!\w*_(?:BUILTINS|NAME)$)|TRUNCAT|(?:^|_)CAP(?:_|$)")
SQL = re.compile(r"\bLIMIT\s+([0-9]+)\b", re.I)
ROW = re.compile(r"Caps:\s+(\S+)\s*\|\s*(pacing|wire|safety|display|nonlimit|drops)\s*\|\s*(\S.*)")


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
                if changed is None or not changed.isdisjoint(range(start, end + 1)):
                    candidates.append((path, start, name, kind))
                else:
                    removed[name, kind] -= 1
    found = {}
    for path, start, name, kind in candidates:
        if removed[name, kind] > 0:
            removed[name, kind] -= 1
        else:
            found.setdefault(f"{path}::{name}", (path, start, name))
    return found


def check(found, event, body):
    if event != "pull_request":
        for path, line, name in found.values():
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
        if re.match(r"Caps:\s+\S+\s*\|\s*drops\s*(?:\||$)", line):
            print("A limit that refuses, drops or holds data needs the owner's explicit approval "
                  "recorded outside this repository and a reviewer to confirm it. CI cannot verify approval.")
            failed = True
        elif not match or match[1] not in found or match[1] in rows:
            failed = True
        else:
            rows.add(match[1])
    for key in sorted(found.keys() - rows):
        path, line, name = found[key]
        print(f"{path}:{line}: {name}")
        failed = True
    if failed:
        print("Use one Caps: <path>::<symbol-or-literal> | pacing|wire|safety|display|nonlimit | "
              "<what happens at the boundary> line per match. Use none new only with no matches.")
    return int(failed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", default="HEAD")
    args = parser.parse_args()
    event = os.getenv("GITHUB_EVENT_NAME")
    try:
        found = signals(Path.cwd(), args.base, args.head)
    except rust.SourceError:
        print("Could not inspect the service diff.")
        return int(event == "pull_request")
    return check(found, event, os.getenv("MOVE_ONLY_PR_BODY", ""))


if __name__ == "__main__":
    raise SystemExit(main())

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
from collections import Counter
from contextlib import closing
from pathlib import Path

import rust_source_tree as rust
from check_source_layout import CRATE, SCOPE_DIR, is_test_file

NAME = re.compile(r"MAX|LIMIT|BUDGET|WINDOW|TRUNCAT|(?:^|_)CAP(?:_|$)")
SQL = re.compile(r"\bLIMIT\s+([0-9]+)\b", re.I)
ROW = re.compile(r"Caps:\s+([^|]+?)\s*\|\s*(pacing|wire|safety|display|nonlimit|drops)\s*\|\s*(\S.*)")


def test_attr(attr):
    return rust.is_test_attr(attr) or re.sub(r"\s+", "", attr) in ("#[cfg(test)]", "#![cfg(test)]")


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
        return not is_test_file(path) and (not contexts or any(
            not any(map(test_attr, context.chain)) for context in contexts))


def code(lex, items):
    """Keep significant tokens, excluding test items and import-only mentions."""
    if any(item.kind == "inner-attr" and test_attr(item.name) for item in items):
        return
    for item in items:
        if item.kind == "use" or any(map(test_attr, item.attrs)):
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


def sites(lex, renamed):
    lines = lex.text.split("\n")
    indices = list(code(lex, lex.items))
    words = [lex.tok(i) for i in indices]

    def line(i):
        return lex.line(lex.tokens[indices[i]].start)

    def literal(method, start, end):
        # On a rename compare by symbol. Within a file only cancel identical
        # moved lines so changing the consumer but keeping the number counts.
        return (method, None if renamed else tuple(part.strip() for part in lines[start-1:end]))

    for i, index in enumerate(indices):
        token, word = lex.tokens[index], words[i]
        if token.kind == "str":
            for match in SQL.finditer(word):
                if match[1].lstrip("0") not in ("", "1"):
                    start = lex.line(token.start + match.start())
                    end = lex.line(token.start + match.start(1))
                    yield match[1], literal("LIMIT", start, end), start, end
        elif token.kind == "num" and i >= 3 and words[i-3:i] in ([".", "take", "("], [".", "truncate", "("]):
            if words[i+1:i+2] == [")"] or words[i+1:i+3] == [",", ")"]:
                start, end = line(i-3), line(i)
                yield word, literal(words[i-2], start, end), start, end
        elif token.kind == "ident" and word.isupper() and NAME.search(word):
            if i and (words[i-1] in ("const", "static") or words[i-2:i] == ["static", "mut"]):
                value, end = initializer(words, i)
                yield word, ("declaration", value), line(i), line(end)
            elif not (word == "MAX" and i >= 3 and words[i-2:i] == [":", ":"]
                      and re.fullmatch(r"[uif](?:size|\d+)", words[i-3])):
                yield word, "use", line(i), line(i)


def changed_paths(repo, base, head):
    output = rust.git(repo, "diff", "-M", "--name-status", "-z", "--diff-filter=AMR",
                      base, head, "--", SCOPE_DIR)
    fields = iter(output.split("\0")[:-1])
    for status in fields:
        old = next(fields)
        path = next(fields) if status.startswith("R") else old
        if path.endswith(".rs") and not is_test_file(path):
            yield path, old if status != "A" and old.endswith(".rs") else None


def added_lines(repo, before, after):
    diff = rust.git(repo, "diff", "--no-color", "--no-ext-diff", "-U0", before, after)
    for start, count in re.findall(r"^@@ -[\d,]+ \+(\d+)(?:,(\d+))? @@", diff, re.M):
        yield from range(int(start), int(start) + int(count or 1))


def signals(repo, base, head):
    paths = dict(changed_paths(repo, base, head))
    found = {}
    if not paths:
        return found
    parents = set(paths.values()) - {None}
    with closing(Modules(repo, base, parents)) as old, closing(Modules(repo, head, paths)) as new:
        for path, prior in paths.items():
            if not new.production(path):
                continue
            renamed = prior is not None and prior != path
            previous = Counter()
            changed = None
            if prior and old.production(prior):
                previous.update((name, kind) for name, kind, *_ in sites(old.lexed(prior), renamed))
                changed = set(added_lines(repo, f"{base}:{prior}", f"{head}:{path}"))
            # Reserve unchanged occurrences first. A move keeps its old allowance,
            # but a second copy of a literal or declaration is new. Uses count once per file.
            candidates = []
            for name, kind, start, end in sites(new.lexed(path), renamed):
                if changed is None or not changed.isdisjoint(range(start, end + 1)):
                    candidates.append((name, kind, start))
                elif kind != "use":
                    previous[name, kind] -= 1
            for name, kind, start in candidates:
                if previous[name, kind] > 0:
                    if kind != "use":
                        previous[name, kind] -= 1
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
        if re.match(r"Caps:[^|]*\|\s*drops\s*(?:\||$)", line):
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
    if not args.base:
        return int(event == "pull_request")
    try:
        found = signals(Path.cwd(), args.base, args.head)
    except rust.SourceError:
        print("Could not inspect the service diff.")
        return int(event == "pull_request")
    return check(found, event, os.getenv("MOVE_ONLY_PR_BODY", ""))


if __name__ == "__main__":
    raise SystemExit(main())

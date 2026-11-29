#!/usr/bin/env python3
"""Fail when a change adds an internal planning label or a private path.

Only what a change adds is checked: the added lines of `git diff <base> <head>`
(every file read as text) and the paths it adds, renames or copies. Renames
are detected, so a moved file does not bring its old lines back up. Text that
is already in the base never fails.

Each pattern below is written so that it cannot match its own source line.
A finding names the file, the new line number and the rule; state the rule in
words or use a neutral placeholder instead.

To check a whole tree, diff it against the empty tree:
  check_added_labels.py --base "$(git hash-object -t tree /dev/null)" --head HEAD
"""

import argparse
import re
import subprocess
import sys

RULES = (
    (re.compile(r"\b(?:RF|CX)[0-9]+\b"), "review role name"),
    (re.compile(r"\bLead[ ]A[0-9]\b|\bA[0-9][-]RESUME\b"), "session role name"),
    (re.compile(r"\bDR[-][0-9]+\b"), "internal decision-record id"),
    (re.compile(r"\bcensus[-]p[0-9]+[-]"), "internal planning phase label"),
    (re.compile(r"\bREL[H]YG\b|\bMAC[A]PP\b"), "internal workstream name"),
    (re.compile(r"side[-]session[-]notes|[.]local[-]state/"), "private local path"),
)
HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class CheckError(Exception):
    pass


def git(*args):
    try:
        return subprocess.run(
            ["git", "--no-replace-objects", "-c", "core.quotePath=false", *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        ).stdout
    except OSError as error:
        raise CheckError(f"cannot run git: {error}") from None
    except subprocess.CalledProcessError as error:
        detail = error.stderr.decode("utf-8", errors="replace").strip()
        raise CheckError(f"git {args[0]} failed: {detail}") from None


def diff(base, head):
    # --text: a binary guess or a `-diff` attribute must not hide added lines.
    return git(
        "diff", "--no-color", "--no-ext-diff", "--no-textconv", "--text", "-U0", "-M",
        "--src-prefix=a/", "--dst-prefix=b/", base, head, "--",
    ).decode("utf-8", errors="replace")


def added_paths(base, head):
    """Destination paths new in head: added, renamed or copied, with or without a hunk."""
    fields = git(
        "diff", "--name-status", "-z", "--no-ext-diff", "-M", "--diff-filter=ACR", base, head, "--",
    ).decode("utf-8", errors="replace").split("\0")
    if fields and fields[-1] == "":
        fields.pop()
    paths, index = [], 0
    while index < len(fields):
        status = fields[index]
        width = 3 if status[:1] in ("R", "C") else 2
        if index + width > len(fields):
            raise CheckError("invalid git diff --name-status output")
        paths.append(fields[index + width - 1])
        index += width
    return paths


def rule_hits(text):
    return [label for pattern, label in RULES if pattern.search(text)]


def added_text(diff_text):
    """Yield (path, line_number, text) for each added line."""
    lines = iter(diff_text.split("\n"))
    path = None
    for line in lines:
        if line.startswith("diff --git "):
            path = None
        elif line.startswith("+++ "):
            target = line[4:].rstrip("\t")
            path = None if target == "/dev/null" else target.removeprefix("b/").strip('"')
        elif match := HUNK.match(line):
            old = 1 if match.group(1) is None else int(match.group(1))
            new_line = int(match.group(2))
            new = 1 if match.group(3) is None else int(match.group(3))
            # Consume exactly the hunk's lines, so an added line that itself
            # starts with "++ " or "@@" is read as content, not as a header.
            while old > 0 or new > 0:
                body = next(lines, None)
                if body is None:
                    raise CheckError(f"truncated diff in {path}")
                if body.startswith("\\"):
                    continue
                if body.startswith("+"):
                    if path is not None:
                        yield path, new_line, body[1:]
                    new_line += 1
                    new -= 1
                elif body.startswith("-"):
                    old -= 1
                else:
                    old -= 1
                    new -= 1
                    new_line += 1


def findings(base, head):
    found = [
        f"{path} (path): {label}" for path in added_paths(base, head) for label in rule_hits(path)
    ]
    for path, number, text in added_text(diff(base, head)):
        found.extend(f"{path}:{number}: {label}" for label in rule_hits(text))
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", required=True, help="commit or tree to compare with")
    parser.add_argument("--head", default="HEAD")
    args = parser.parse_args(argv)
    try:
        found = findings(args.base, args.head)
    except CheckError as error:
        print(f"check_added_labels: {error}", file=sys.stderr)
        return 2
    for line in found:
        print(line)
    print(f"check_added_labels: {len(found)} finding(s)")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())

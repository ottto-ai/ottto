#!/usr/bin/env python3
"""Synthetic regressions for check_added_labels.py.

Every label below is built from parts, so this file never matches a rule.
"""
import contextlib
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("check_added_labels.py").resolve()
spec = importlib.util.spec_from_file_location("check_added_labels", SCRIPT)
labels = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = labels
spec.loader.exec_module(labels)

GIT_ENV = {
    **os.environ,
    "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.invalid",
    "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
}
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

# One sample per pattern, and the rule it must report.
HITS = {
    "R" + "F1 approved it": "review role name",
    "C" + "X2 found it": "review role name",
    "Lead" + " A2 asked": "session role name",
    "A2" + "-RESUME note": "session role name",
    "after D" + "R-349": "internal decision-record id",
    'name("census' + '-p2-quiet")': "internal planning phase label",
    "the RELH" + "YG fixes": "internal workstream name",
    "the MACA" + "PP release": "internal workstream name",
    "see side-session" + "-notes/x.md": "private local path",
    "wrote .local" + "-state/runs.jsonl": "private local path",
}
NEAR_MISSES = [
    "an ADR-12 record",
    "RFC 9110",
    "P1 priority, A1 cell, D1 drive",
    "Lead A rows",
    "forbidden = {'.local-state', 'target'}",
    "census-phase two",
    "DR-x",
    "RELHYGIENE",
]


class AddedLabelTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        previous = os.getcwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, previous)
        self.git("init", "-q", "-b", "main")

    def git(self, *args):
        return subprocess.run(
            ["git", *args], cwd=self.root, env=GIT_ENV, check=True,
            stdout=subprocess.PIPE, text=True,
        ).stdout.strip()

    def commit(self, files):
        for name, text in files.items():
            path = self.root / name
            if text is None:
                path.unlink()
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "step")
        return self.git("rev-parse", "HEAD")

    def run_check(self, base, head="HEAD"):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            status = labels.main(["--base", base, "--head", head])
        return status, out.getvalue()

    def test_each_pattern_fails_on_an_added_line(self):
        base = self.commit({"README.md": "start\n"})
        self.commit({"README.md": "start\n" + "".join(f"{text}\n" for text in HITS)})
        status, out = self.run_check(base)
        self.assertEqual(status, 1)
        for number, rule in enumerate(HITS.values(), start=2):
            self.assertIn(f"README.md:{number}: {rule}\n", out)
        self.assertIn(f"{len(HITS)} finding(s)", out)

    def test_near_misses_pass(self):
        base = self.commit({"README.md": "start\n"})
        self.commit({"notes.txt": "".join(f"{text}\n" for text in NEAR_MISSES)})
        self.assertEqual(self.run_check(base), (0, "check_added_labels: 0 finding(s)\n"))

    def test_text_already_in_the_base_never_fails(self):
        old = "the RELH" + "YG fixes\n"
        base = self.commit({"a.md": old + "one\n", "b.md": old})
        self.commit({"a.md": old + "two\n", "c/b.md": old, "b.md": None})
        status, out = self.run_check(base)
        self.assertEqual(status, 0, out)

    def test_a_rename_with_an_edit_reports_only_the_edit(self):
        old = "".join(f"line {n}\n" for n in range(20)) + "after D" + "R-349\n"
        base = self.commit({"old.md": old})
        self.commit({"old.md": None, "new.md": old + "C" + "X2 found it\n"})
        status, out = self.run_check(base)
        self.assertEqual(status, 1)
        self.assertEqual(out.splitlines()[0], "new.md:22: review role name")
        self.assertIn("1 finding(s)", out)

    def test_an_added_path_fails(self):
        base = self.commit({"README.md": "start\n"})
        self.commit({"docs/side-session" + "-notes/a.md": "fine\n"})
        status, out = self.run_check(base)
        self.assertEqual(status, 1)
        self.assertIn("-notes/a.md (path): private local path", out)

    def test_a_path_with_no_text_hunk_still_fails(self):
        notes = "side-session" + "-notes"
        base = self.commit({"clean.md": "fine\n"})
        self.commit({"clean.md": None, f"{notes}/moved.md": "fine\n", f"{notes}/empty.md": ""})
        status, out = self.run_check(base)
        self.assertEqual(status, 1)
        self.assertIn(f"{notes}/moved.md (path): private local path", out)
        self.assertIn(f"{notes}/empty.md (path): private local path", out)

    def test_an_edit_to_an_existing_matching_path_checks_only_its_lines(self):
        path = "docs/side-session" + "-notes.md"
        base = self.commit({path: "one\n"})
        self.commit({path: "one\ntwo\n"})
        self.assertEqual(self.run_check(base)[0], 0)

    def test_binary_and_no_diff_files_are_read_as_text(self):
        base = self.commit({".gitattributes": "*.dat -diff\n"})
        label = "R" + "F1"
        (self.root / "blob.bin").write_bytes(b"\x00\x01\n" + label.encode() + b"\n")
        self.commit({"notes.dat": f"{label}\n"})
        status, out = self.run_check(base)
        self.assertEqual(status, 1)
        self.assertIn("blob.bin:2: review role name", out)
        self.assertIn("notes.dat:1: review role name", out)

    def test_an_added_line_that_looks_like_a_diff_header_is_content(self):
        base = self.commit({"a.md": "one\n"})
        self.commit({"a.md": "one\n++ R" + "F1\n@@ -1 +1 @@ C" + "X3\n"})
        status, out = self.run_check(base)
        self.assertEqual(status, 1)
        self.assertIn("a.md:2: review role name", out)
        self.assertIn("a.md:3: review role name", out)

    def test_a_whole_tree_check_against_the_empty_tree(self):
        self.commit({"a.md": "ok\n", "b.md": "after D" + "R-7\n"})
        status, out = self.run_check(EMPTY_TREE)
        self.assertEqual(status, 1)
        self.assertIn("b.md:1: internal decision-record id", out)

    def test_an_unknown_base_is_an_error(self):
        self.commit({"a.md": "ok\n"})
        self.assertEqual(self.run_check("0" * 40)[0], 2)

    def test_the_checker_and_this_test_match_no_rule(self):
        for path in (SCRIPT, Path(__file__).resolve()):
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                self.assertEqual(labels.rule_hits(line), [], f"{path.name}:{number}")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Exercise the service limit check against synthetic git revisions."""
import subprocess
import sys
import unittest
from pathlib import Path

from test_check_file_moves import GIT_ENV, Repo

SCRIPT = Path(__file__).with_name("check_service_caps.py").resolve()
SRC = "crates/ottto-service/src"
FILE = f"{SRC}/lib.rs"
MAP = "const MAX_ENTRIES: usize = 16;\n"
ROW = f"Caps: {FILE}::MAX_ENTRIES | display | Show remaining entries in the next view."


class ServiceCaps(unittest.TestCase):
    def revisions(self, before, after):
        self.repo = Repo(self)
        self.base = self.repo.commit(before)
        self.head = self.repo.commit(after)

    def check(self, body=None, *, event="pull_request", status=1):
        env = dict(GIT_ENV, GITHUB_EVENT_NAME=event)
        env.pop("MOVE_ONLY_PR_BODY", None)
        if body is not None:
            env["MOVE_ONLY_PR_BODY"] = body
        result = subprocess.run([sys.executable, "-B", str(SCRIPT), "--base", self.base, "--head", self.head],
                                cwd=self.repo.root, env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        return result.stdout

    def test_map_and_newest_window_need_separate_rows(self):
        """[regress] A 16-entry map and newest 5,000 results both need review."""
        sql = 'const SQL: &str = r#"SELECT id FROM events ORDER BY id DESC limit\n 5000"#;\n'
        self.revisions({}, {FILE: MAP + sql + "fn insert() { if map.len() == MAX_ENTRIES { return; } }"})
        output = self.check()
        self.assertIn(f"{FILE}:1: MAX_ENTRIES", output)
        self.assertIn(f"{FILE}:2: 5000", output)
        self.assertNotIn("SELECT", output)
        self.assertIn("5000", self.check(ROW))
        self.check(ROW + f"\nCaps: {FILE}::5000 | pacing | Resume with older rows.", status=0)

    def test_only_visible_consistent_disclosures_count(self):
        """[behaviour] Template comments, empty explanations and self-approval cannot pass."""
        self.revisions({}, {FILE: MAP})
        for body in ("Caps: none new", "Caps: none new\n" + ROW, f"<!--\n{ROW}\n-->",
                     ROW.replace("display", "other"), ROW.rsplit("|", 1)[0] + "|  ", ROW + "\n" + ROW):
            with self.subTest(body=body):
                self.check(body)
        self.assertIn("approval", self.check(ROW.replace("display", "drops")))
        self.check("<!-- Caps: none new -->\n" + ROW, status=0)

    def test_only_pr_events_enforce(self):
        """[behaviour] Missing PR body fails, pushes and merge groups report only."""
        self.revisions({}, {FILE: MAP})
        self.check()
        for event in ("push", "merge_group"):
            self.assertIn("MAX_ENTRIES", self.check(event=event, status=0))

    def test_first_consumer_in_another_file(self):
        """[behaviour] Imports don't excuse new uses. Further uses in the same file are quiet."""
        consumer = f"{SRC}/rows.rs"
        imports = "use super::MAX_ENTRIES;\n"
        use = "fn read() { read_rows(MAX_ENTRIES); }\n"
        self.revisions({FILE: MAP + use, consumer: imports},
                       {FILE: MAP + use + "fn more() { read_rows(MAX_ENTRIES); }", consumer: imports + use})
        self.assertIn(f"{consumer}:2: MAX_ENTRIES", self.check())
        self.check(ROW.replace(FILE, consumer), status=0)

    def test_multiline_value_change_and_unchanged_declarations(self):
        """[behaviour] Compare initializer tokens, ignoring comments, whitespace and old bounds."""
        static = "static WORK_BUDGET: usize =\n    64;\n"
        self.revisions({FILE: MAP + static}, {FILE: MAP.replace("16", "/* count */ 16") + static.replace("64", "32")})
        self.check(f"Caps: {FILE}::WORK_BUDGET | wire | Start a new frame.", status=0)

    def test_literal_calls(self):
        """[behaviour] Count new literal calls, including a second copy and a multiline call."""
        old = "fn old() { items.take(5_000); }\n"
        self.revisions({FILE: old}, {FILE: old + "fn new() { items.take(5_000); v.truncate(\n 2); }"})
        output = self.check()
        self.assertIn("5_000", output)
        self.assertIn("2: 2", output)
        self.check(f"Caps: {FILE}::5_000 | pacing | Next batch continues.\n"
                   f"Caps: {FILE}::2 | safety | Split at the boundary.", status=0)

    def test_moving_a_literal_and_changing_its_consumer(self):
        """[regress] A moved call is quiet. Applying its number to different data is new."""
        call = "    rows.take(32);\n"
        other = "    read();\n    more();\n"
        after = "fn f() {\n" + other + call + "}\n"
        self.revisions({FILE: "fn f() {\n" + call + other + "}\n"}, {FILE: after})
        self.check(status=0)
        self.head = self.repo.commit({FILE: after.replace("rows", "entries")})
        self.assertIn("32", self.check())

    def test_excludes_tests_comments_and_unrelated_names(self):
        """[behaviour] Ignore test code, unrelated literals, capacity and capture names."""
        self.revisions({}, {
            FILE: """#[cfg(test)] mod support;
                #[cfg(test)] mod fixtures { const WINDOW: usize = 32; }
                #[tokio::test] async fn t() { data.take(42); }
                mod tests { static TRUNCATED: usize = 3; }
                const CAPTURE_SOURCE: &str = ".take(7)";
                const INITIAL_CAPACITY: usize = 16;
                fn f() { call(usize::MAX); sql("SELECT id FROM events LIMIT 1"); }
                // data.truncate(12)
                /* const ROW_CAP: usize = 4; */""",
            f"{SRC}/support.rs": MAP, f"{SRC}/tests/sample.rs": MAP, f"{SRC}/sample_tests.rs": MAP,
            f"{SRC}/only.rs": "#![cfg(test)]\n" + MAP, "crates/other/src/lib.rs": MAP,
        })
        self.check(status=0)
        self.check("Caps: none new", status=0)
        self.check(ROW.replace("display", "drops"))

    def test_renamed_file_keeps_existing_symbols(self):
        """[behaviour] Move existing bounds unchanged, then change one on a rename."""
        text = MAP + "const ROW_CAP: usize = 128;\nfn old() { items.take(4); }\n"
        moved = f"{SRC}/rows.rs"
        self.revisions({FILE: text}, {FILE: None, moved: text})
        self.check(status=0)
        self.head = self.repo.commit({moved: text.replace("128", "256")})
        self.check(f"Caps: {moved}::ROW_CAP | nonlimit | Just a counter label.", status=0)


if __name__ == "__main__":
    unittest.main()

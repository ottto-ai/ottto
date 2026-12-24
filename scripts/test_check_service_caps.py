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
DROPS = f"Caps: {FILE}::MAX_ENTRIES | drops | Entries past it are left out and logged."
LIST = "scripts/check_service_caps.py"
ENTRY = {"value": "16", "drops": "Entries past it are left out.", "log": "entries_left_out count=",
         "date": "2000-01-01"}


def listed(entry=ENTRY, key=f"{FILE}::MAX_ENTRIES"):
    return {LIST: f"DROP_EXCEPTIONS = {({key: entry})!r}\n"}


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
        """[behaviour] A new map bound and newest 5,000 results need separate rows."""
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

    def test_a_listed_drop_passes(self):
        """[behaviour] An entry on the base commit lets that constant drop, at its value."""
        self.revisions(listed(), {FILE: "// const MAX_ENTRIES was 8\nconst /* rows */ " + MAP.removeprefix("const ")})
        self.check(DROPS, status=0)
        self.assertIn("MAX_ENTRIES", self.check())
        for value, code in (("4 * 1024", "4\n * 1024"), ("16usize", "16usize"), ("1_6_usize", "1_6_usize")):
            with self.subTest(value=value):
                self.revisions(listed(dict(ENTRY, value=value)), {FILE: MAP.replace("16", code)})
                self.check(DROPS, status=0)

    def test_an_unlisted_drop_fails(self):
        """[behaviour] Another constant, another file or a plain number is not covered by an entry."""
        other = f"{SRC}/rows.rs"
        self.revisions(listed(), {FILE: MAP + "const ROW_CAP: usize = 16;\nfn f() { rows.take(16); }\n",
                                  other: "fn g() { rows.take(super::MAX_ENTRIES); }\n"})
        rest = (f"{ROW.replace(FILE, other)}\nCaps: {FILE}::ROW_CAP | wire | Next frame.\n"
                f"Caps: {FILE}::16 | wire | Next frame.")
        self.check(DROPS + "\n" + rest, status=0)
        for kept in ("ROW_CAP | wire", "16 | wire"):
            with self.subTest(kept=kept):
                body = rest.replace(kept, kept.replace("wire", "drops"))
                self.assertIn("DROP_EXCEPTIONS", self.check(DROPS + "\n" + body))
        self.assertIn(f"{other}::MAX_ENTRIES: a limit", self.check(DROPS + "\n" + rest.replace("display", "drops")))

    def test_the_name_belongs_to_the_listed_constant_only(self):
        """[behaviour] An entry can't cover another constant that a use of the same name may mean."""
        other = f"{SRC}/other.rs"
        for text, more in ((MAP + "fn f() { v.truncate(other::MAX_ENTRIES); }\n", {other: MAP.replace("16", "8")}),
                           (MAP + "mod inner { use super::other::OTHER as MAX_ENTRIES; }\n", {}),
                           (MAP + "mod inner { use super::OTHER as /* 8 */ r#MAX_ENTRIES; }\n", {}),
                           (MAP + "mod inner { const MAX_ENTRIES: usize = 16; }\n", {}),
                           (MAP.replace("const", "static mut") + "fn f() { MAX_ENTRIES = 8; }\n", {})):
            with self.subTest(text=text):
                self.revisions(dict(listed(), **more), {FILE: text})
                self.assertIn("no other constant or import", self.check(DROPS))

    def test_a_change_cannot_list_its_own_limit(self):
        """[behaviour] The list counts from the base commit only."""
        self.revisions({}, dict(listed(), **{FILE: MAP}))
        self.assertIn("base commit", self.check(DROPS))

    def test_another_value_needs_another_entry(self):
        """[behaviour] Lowering, raising or renaming the number of a listed limit fails."""
        self.revisions(dict(listed(), **{FILE: MAP}), {FILE: MAP.replace("16", "8")})
        self.assertIn("this constant and value", self.check(DROPS))
        for text in (MAP.replace("16", "32"), MAP.replace("16", "OTHER"),
                     MAP + "mod inner { " + MAP.replace("16", "8") + " }"):
            with self.subTest(text=text):
                self.head = self.repo.commit({FILE: text})
                self.assertIn("this constant and value", self.check(DROPS))

    def test_an_incomplete_entry_is_refused(self):
        """[behaviour] An entry can't be added without its log line, value, text and date."""
        for change in ({"log": ""}, {"log": "  "}, {"log": None}, {"drops": ""}, {"date": "soon"},
                       {"date": "2026-02-31"}, {"value": "OTHER"}):
            with self.subTest(change=change):
                self.revisions({}, listed(dict(ENTRY, **change)))
                self.assertIn(f'"{next(iter(change))}" is empty or malformed', self.check("Caps: none new"))
        no_log = {name: text for name, text in ENTRY.items() if name != "log"}
        plain = listed()[LIST]
        for text, message in ((listed(no_log)[LIST], "give exactly"), (listed(key="MAX_ENTRIES")[LIST], "full path"),
                              ("DROP_EXCEPTIONS = dict(a=1)\n", "single plain"), (plain + plain, "single plain"),
                              (plain.replace(" =", ": dict =", 1), "single plain"),
                              (f"if True:\n    {plain}", "single plain"),
                              ("DROP_EXCEPTIONS = {}\nDROP_EXCEPTIONS['a'] = {}\n", "single plain")):
            with self.subTest(text=text):
                self.revisions({}, {LIST: text})
                self.assertIn(message, self.check("Caps: none new"))
        self.revisions({}, dict(listed(no_log), **{FILE: MAP}))
        self.assertIn(f"{FILE}:1: MAX_ENTRIES", self.check(event="merge_group", status=0))

    def test_the_list_in_this_repository_is_complete(self):
        """[behaviour] Every entry of the real list is readable."""
        self.revisions({}, {LIST: SCRIPT.read_text()})
        self.check("Caps: none new", status=0)

    def test_only_pr_events_enforce(self):
        """[behaviour] Missing PR body fails, pushes and merge groups report only."""
        self.revisions({}, {FILE: MAP})
        self.check()
        for event in ("push", "merge_group"):
            self.assertIn("MAX_ENTRIES", self.check(event=event, status=0))

    def test_second_consumer_in_the_same_file(self):
        """[regress] A second map can inherit the same 16-entry bound."""
        old = MAP + "fn insert() { if map.len() == MAX_ENTRIES { return; } }\n"
        new = "fn collect() { let limit = runtime.then_some(MAX_ENTRIES); }\n"
        self.revisions({FILE: old}, {FILE: old + new})
        self.assertIn(f"{FILE}:3: MAX_ENTRIES", self.check())
        self.check(ROW, status=0)

    def test_first_consumer_in_another_file(self):
        """[behaviour] An existing import doesn't excuse a new use."""
        consumer = f"{SRC}/rows.rs"
        imports = "use super::MAX_ENTRIES;\n"
        use = "fn read() { read_rows(MAX_ENTRIES); }\n"
        self.revisions({FILE: MAP + use, consumer: imports},
                       {consumer: imports + use})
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

    def test_arithmetic_arguments(self):
        """[regress] Include arithmetic byte bounds, skip expressions with runtime names."""
        self.revisions({}, {FILE: """fn read() {
            file.take(2 * 1024 * 1024 + 1);
            data.truncate((4 * 8) | 1,);
            stream.take(remaining + 1);
        }"""})
        body = (f"Caps: {FILE}::2*1024*1024+1 | safety | Check for an extra byte.\n"
                f"Caps: {FILE}::(4*8)|1 | display | Show a shorter preview.")
        self.check(body, status=0)
        self.assertIn("approval", self.check(body.replace("display", "drops")))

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
            FILE: """#[cfg(all(test, unix))] mod support;
                #[cfg(all(any(unix, windows), test))] fn demo() { items.take(4); }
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

    def test_window_names_that_are_not_limits(self):
        """[regress] A context window's name list or file name is quiet. A row window is not."""
        quiet = 'const WINDOW_BUILTINS: &str = "a";\nconst WINDOW_LOCK_FILE_NAME: &str = "b";\n'
        self.revisions({}, {FILE: quiet})
        self.check(status=0)
        self.head = self.repo.commit({FILE: quiet + "const ROW_WINDOW: usize = 5;\nconst MAX_WINDOW_NAME: usize = 9;\n"})
        output = self.check()
        self.assertIn(f"{FILE}:3: ROW_WINDOW", output)
        self.assertIn(f"{FILE}:4: MAX_WINDOW_NAME", output)

    def test_split_moves_only_existing_sites(self):
        """[behaviour] A split carries existing bounds with it. A new one still needs review."""
        moved = f"{SRC}/rows.rs"
        keep = "fn keep() {}\n"
        chunk = MAP + "fn read() { rows.take(MAX_ENTRIES); data.truncate(32); }\n"
        self.revisions({FILE: keep + chunk}, {FILE: keep, moved: chunk})
        self.check(status=0)
        self.head = self.repo.commit({moved: chunk + "const BYTE_LIMIT: usize = 512;\n"})
        self.assertIn(f"{moved}:3: BYTE_LIMIT", self.check())
        self.check(f"Caps: {moved}::BYTE_LIMIT | wire | Start the next frame.", status=0)

    def test_renamed_file_keeps_existing_symbols(self):
        """[behaviour] Move existing bounds unchanged, then change one on a rename."""
        text = MAP + "const ROW_CAP: usize = 128;\nfn old() { items.take(4); }\n"
        moved = f"{SRC}/rows.rs"
        self.revisions({FILE: text}, {FILE: None, moved: text})
        self.check(status=0)
        self.head = self.repo.commit({moved: text.replace("128", "256")})
        self.check(f"Caps: {moved}::ROW_CAP | nonlimit | Just a counter label.", status=0)
        self.head = self.repo.commit({moved: text.replace("items.take", "rows.take")})
        self.assertIn(f"{moved}:3: 4", self.check())


if __name__ == "__main__":
    unittest.main()

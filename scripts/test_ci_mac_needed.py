#!/usr/bin/env python3
"""Regressions for ci_mac_needed.py and for the workflows that use its answer."""
import contextlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

import ci_mac_needed as needed
import mac_batch
import test_workflow_runner_policy as policy

ROOT = Path(__file__).resolve().parent.parent
BASE = '''use std::fs;

pub fn portable() -> u32 {
    1
}

pub fn branches() -> u32 {
    #[cfg(target_os = "macos")]
    {
        fs::metadata("/").ok();
    }
    2
}

#[cfg(target_os = "macos")]
pub fn native() -> u32 {
    3
}

#[cfg(unix)]
pub fn both_platforms() -> u32 {
    4
}
'''
SHARED = "crates/ottto-service/src/shared.rs"


class DecisionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.git("init", "-q")
        self.write(SHARED, BASE)
        self.write("crates/ottto-service/src/snapshot_watcher/queue.rs", "pub fn plain() {}\n")
        self.write("docs/guide.md", "one\n")
        self.base = self.commit()

    def git(self, *args):
        return subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
            cwd=self.root, check=True, capture_output=True, text=True).stdout.strip()

    def write(self, path, text):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "change")
        return self.git("rev-parse", "HEAD")

    def reasons(self, base=None):
        return needed.reasons(mac_batch.Runner(str(self.root)), base or self.base, self.commit())

    def test_portable_changes_need_no_mac(self):
        self.write(SHARED, BASE.replace("    1\n", "    10\n").replace("    4\n", "    40\n"))
        self.write("docs/guide.md", "two\n")
        self.write("crates/ottto-service/src/brand_new.rs", "pub fn added() -> u32 {\n    7\n}\n")
        self.assertEqual(self.reasons(), [])

    def test_macos_code_in_a_shared_file_needs_the_mac(self):
        for old, new in (("    2\n", "    20\n"),  # a function with an OS branch
                         ("    3\n", "    30\n"),  # a macOS-only function
                         ('#[cfg(target_os = "macos")]\npub fn native() -> u32 {\n    3\n}\n\n', "")):  # deleted
            with self.subTest(old=old):
                self.git("checkout", "-q", self.base)
                self.write(SHARED, BASE.replace(old, new, 1))
                self.assertTrue(self.reasons())

    def test_native_words_and_neighbouring_attributes_count(self):
        self.write(SHARED, BASE.replace("    1\n", '    run("launchctl")\n'))
        self.assertIn("launchctl", " ".join(self.reasons()))
        self.git("checkout", "-q", self.base)
        self.write(SHARED, BASE.replace("    1\n", '    home.join("Library").join("Logs")\n'))
        self.assertIn("Library", " ".join(self.reasons()))
        self.git("checkout", "-q", self.base)
        self.write(SHARED, BASE.replace("use std::fs;\n", 'use std::fs;\n#[cfg(target_os = "macos")]\nuse std::io;\n'))
        self.assertTrue(self.reasons())

    def test_unreadable_rust_changes_need_the_mac(self):
        target = self.root / SHARED
        for change in (lambda: target.write_bytes(BASE.encode() + b"\0"), lambda: target.chmod(0o755)):
            self.git("checkout", "-q", "-f", self.base)
            change()
            self.assertIn("without readable lines", " ".join(self.reasons()))

    def test_macos_size_assertions_cover_the_files_declarations(self):
        sized = BASE + ('\npub struct Entry {\n    pub first: u64,\n}\n\nimpl Entry {\n    pub fn size() -> u32 {\n'
                        '        1\n    }\n}\n' + "\n" * 8 + '#[cfg(all(test, target_os = "macos"))]\n'
                        'const _: () = assert!(std::mem::size_of::<Entry>() == 8);\n')
        self.write(SHARED, sized)
        before = self.commit()
        self.write(SHARED, sized.replace("first: u64,\n", "first: u64,\n    pub second: u8,\n"))
        self.assertIn("size assertions", " ".join(self.reasons(before)))
        self.git("checkout", "-q", before)
        self.write(SHARED, sized.replace("        1\n", "        2\n"))
        self.assertEqual(self.reasons(before), [])

    def test_listed_paths_need_the_mac_even_for_portable_text(self):
        self.write("crates/ottto-service/src/snapshot_watcher/queue.rs", "pub fn plain() { let _ = 1; }\n")
        self.assertIn("listed", self.reasons()[0])
        self.git("checkout", "-q", self.base)
        self.write("crates/ottto-service/src/snapshot_watcher/notes.md", "x\n")
        self.assertTrue(self.reasons())

    def test_a_moved_macos_file_counts_on_both_sides(self):
        self.git("checkout", "-q", self.base)
        (self.root / SHARED).rename(self.root / "crates/ottto-service/src/renamed.rs")
        found = " ".join(self.reasons())
        self.assertIn("shared.rs", found)
        self.assertIn("renamed.rs", found)

    def test_a_selected_mac_test_needs_the_mac(self):
        rule = next(rule for rule in needed.coverage.read_selectors(needed.coverage.MANIFEST) if "::*" not in rule)
        name = rule.rsplit("::", 1)[1]
        self.write(SHARED, BASE + f"\n#[test]\nfn {name}() {{\n    assert!(true);\n}}\n")
        self.assertIn("macOS test selection", " ".join(self.reasons()))

    def test_a_selected_test_module_needs_the_mac(self):
        rules = needed.coverage.read_selectors(needed.coverage.MANIFEST)
        name = next(rule for rule in rules if rule.endswith("::*")).split("::")[-2]
        for path, text in ((SHARED, BASE + f"\nmod {name} {{\n    #[test]\n    fn plain() {{\n    }}\n}}\n"),
                           (f"crates/ottto-cli/src/{name}.rs", "#[test]\nfn plain() {\n}\n")):
            with self.subTest(path=path):
                self.git("checkout", "-q", "-f", self.base)
                self.write(path, text)
                self.assertIn("macOS test selection", " ".join(self.reasons()))

    def test_unusual_file_names_are_read(self):
        self.write("crates/ottto-service/src/with space.rs", "pub fn added() -> u32 {\n    7\n}\n")
        self.assertEqual(self.reasons(), [])
        self.git("checkout", "-q", self.base)
        self.write('crates/ottto-service/src/with"quote.rs', "pub fn added() -> u32 {\n    7\n}\n")
        self.assertIn("without readable lines", " ".join(self.reasons()))

    def test_diff_content_that_looks_like_a_header(self):
        self.write(SHARED, BASE + "/*\n++ b/other.rs\n-- a/other.rs\n@@ -1 +1 @@\n*/\n")
        before = self.commit()
        self.write(SHARED, BASE)
        self.assertEqual(self.reasons(before), [])

    def test_errors_give_no_answer(self):
        for base, head in ((self.base, self.base), (self.base, "0" * 40), ("main", self.base)):
            with self.subTest(base=base, head=head), contextlib.redirect_stderr(io.StringIO()), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(
                    needed.main(["--base", base, "--head", head, "--repo-dir", str(self.root)]), 1)
            self.assertEqual(out.getvalue(), "")

    def test_the_answer_is_the_last_line(self):
        self.write("docs/guide.md", "two\n")
        head = self.commit()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(needed.main(["--base", self.base, "--head", head, "--repo-dir", str(self.root)]), 0)
        self.assertEqual(out.getvalue(), "needed=false\n")


class PathListTests(unittest.TestCase):
    def test_every_pattern_matches_a_tracked_file(self):
        # A renamed module must not silently leave the list.
        tracked = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True,
                                 text=True).stdout.split("\0")
        wanted, dropped = needed.read_patterns()
        future = {".gitattributes", "*clippy.toml", "*.mm", "*.swift", "*.plist", "*.entitlements"}
        dead = [rule for rule in (*wanted, *dropped)
                if rule not in future and not any(needed.fnmatchcase(path, rule) for path in tracked)]
        self.assertEqual(dead, [])

    def test_named_areas_are_listed(self):
        patterns = needed.read_patterns()
        for path in ("Cargo.lock", "crates/Cargo.lock", "crates/ottto-service/Cargo.toml", "crates/ottto-service/build.rs",
                     "crates/ottto-service/src/snapshot_watcher.rs", "crates/ottto-service/src/xpc_mach.rs",
                     "crates/ottto-service/src/macos_service.rs", "crates/ottto-service/src/keychain.rs",
                     "crates/ottto-core/src/token_store.rs", "crates/ottto-service/src/command_env.rs", ".github/workflows/ci.yml",
                     "scripts/ci_mac_needed.py", "scripts/ci_macos_paths.txt", "scripts/ci_macos_runtime_tests.txt"):
            with self.subTest(path=path):
                self.assertIsNotNone(needed.listed(path, patterns))


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        load = policy.loaders()[0][1]
        self.ci, self.main = (
            load((ROOT / ".github/workflows" / name).read_text(encoding="utf-8")) for name in ("ci.yml", "mac-main.yml"))

    @staticmethod
    def words(run):
        return " ".join(re.sub(r"(?m)^\s*#.*$", "", run).split())

    def test_the_mac_is_skipped_only_on_an_explicit_no(self):
        condition = self.ci["jobs"]["rust-macos"]["if"]
        self.assertIn("!(needs.mac-needed.result == 'success' && needs.mac-needed.outputs.needed == 'false')", condition)
        self.assertIn("!cancelled()", condition)
        rust = self.ci["jobs"]["rust"]
        self.assertIn("mac-needed", rust["needs"])
        self.assertIn("always()", rust["if"])
        gate = next(step for step in rust["steps"] if step.get("name") == "Require Rust children")
        self.assertIn("needs.mac-needed.result == 'success'", gate["env"]["MAC_NEEDED"])

    def test_receipts_are_downloaded_by_name(self):
        # A pattern that matches one artifact unpacks without the artifact's folder.
        for workflow in (self.ci, self.main):
            for job in workflow["jobs"].values():
                for step in job.get("steps", []):
                    if step.get("uses", "").startswith("actions/download-artifact@"):
                        with self.subTest(step=step.get("name")):
                            self.assertIn("name", step["with"])
                            self.assertNotIn("pattern", step["with"])

    def test_the_coverage_check_finds_each_modes_receipts(self):
        """Run the check's own commands on exactly the folders its downloads make."""
        steps = self.ci["jobs"]["rust"]["steps"]
        both = "github.event_name == 'merge_group' || inputs.rust_compare"
        modes = {both: {"linux", "split", "compare"}, f"({both}) && env.RUST_MODE != 'linux'": {"split", "compare"},
                 "inputs.rust_compare": {"compare"}}
        verify = next(step for step in steps if step.get("name") == "Verify Rust coverage")
        self.assertEqual(verify["if"], both)
        downloads = [step for step in steps if step.get("uses", "").startswith("actions/download-artifact@")]
        sha = "a" * 40

        def check(mode, skip=None):
            with tempfile.TemporaryDirectory() as temp:
                names = set()
                for step in downloads:
                    name, attempt = step["with"]["name"].split("-${{", 1)
                    self.assertEqual(attempt, " github.run_attempt }}")
                    if mode not in modes[step["if"]] or name == skip:
                        continue
                    names.add(name)
                    folder = Path(step["with"]["path"].replace("${{ runner.temp }}", temp))
                    folder.mkdir(parents=True)
                    for workspace in ("runtime", "connectors"):
                        ids = [f"{workspace}/unit src/lib.rs\tworks"]
                        (folder / f"{workspace}.json").write_text(
                            json.dumps({"sha": sha, "executed": ids, "mac_catalog": ids}), encoding="utf-8")
                proc = subprocess.run(
                    ["bash", "-c", verify["run"]], cwd=ROOT, capture_output=True, text=True,
                    env={**os.environ, "RUNNER_TEMP": temp, "GITHUB_SHA": sha, "GITHUB_RUN_ATTEMPT": "1",
                         "RUST_MODE": mode, "PYTHONDONTWRITEBYTECODE": "1"})
                return names, proc

        receipts = {"linux": {"rust-coverage-ubuntu"}, "split": {"rust-coverage-ubuntu", "rust-coverage-macos"},
                    "compare": {"rust-coverage-ubuntu", "rust-coverage-macos", "rust-coverage-macos-full"}}
        for mode, expected in receipts.items():
            with self.subTest(mode=mode):
                names, proc = check(mode)
                self.assertEqual(names, expected)
                self.assertEqual(proc.returncode, 0, proc.stderr)
            for missing in expected:
                with self.subTest(mode=mode, missing=missing):
                    self.assertNotEqual(check(mode, skip=missing)[1].returncode, 0)

    def test_both_mac_jobs_run_the_same_commands(self):
        queue = {step["name"]: step for step in self.ci["jobs"]["rust-macos"]["steps"]}
        main = {step["name"]: step for step in self.main["jobs"]["mac-1"]["steps"]}
        for name in ("Check macOS test selection", "macOS-native public surface checks", "Runtime clippy",
                     "Connector clippy", "Discover Mac connector tests"):
            with self.subTest(step=name):
                self.assertEqual(self.words(queue[name]["run"]), self.words(main[name]["run"]))
        # The queue assembles these arguments from its mode; compare the parts.
        tests = self.words(main["Runtime tests"]["run"])
        for part in re.findall(r"args\+?=\((.*?)\)", queue["Runtime tests"]["run"]):
            with self.subTest(part=part):
                self.assertIn(part.replace('"$OTTTO_CI_SELECTION"', "macos"), tests)
        self.assertEqual(self.ci["jobs"]["rust-macos"]["runs-on"], self.main["jobs"]["mac-1"]["runs-on"])
        for key in ("OTTTO_REQUIRE_LAYOUT", "CARGO_PROFILE_TEST_DEBUG"):
            self.assertEqual(self.ci["jobs"]["rust-macos"]["env"][key], self.main["jobs"]["mac-1"]["env"][key])
        # Every step of the queue's Mac job is here, except those for other modes.
        self.assertEqual(set(queue) - set(main), {
            "Identify partial pre-check", "Rust format", "Connector format", "Connector tests",
            "Filtered Rust tests (partial pre-check)"})

    def test_a_retry_starts_only_when_no_runner_came(self):
        jobs = self.main["jobs"]
        decision = self.ci["jobs"]["mac-needed"]
        self.assertIs(decision["continue-on-error"], True)
        # The answer is the step's last command, so a failed step leaves none.
        self.assertTrue(decision["steps"][-1]["run"].rstrip().endswith('>> "$GITHUB_OUTPUT"'))
        self.assertEqual(decision["steps"][-1]["run"].count("GITHUB_OUTPUT"), 1)
        for number in (2, 3, 4):
            job, before = jobs[f"mac-{number}"], f"mac-{number - 1}"
            self.assertEqual(job["needs"], ["plan", before])
            self.assertEqual(job["if"], "${{ always() && needs." + before + ".result == 'abandoned' }}")
            self.assertEqual(job["steps"], jobs["mac-1"]["steps"])
            self.assertEqual(job["runs-on"], "macos-15")
        self.assertNotIn("mac-5", jobs)
        self.assertEqual({"plan", "mac-1", "mac-2", "mac-3", "mac-4"}, set(jobs["verdict"]["needs"]))

    def test_the_main_workflow_only_reads_and_tests_its_own_commit(self):
        for scope in [self.main, *self.main["jobs"].values()]:
            self.assertLessEqual(set((scope.get("permissions") or {}).values()), {"read"})
        self.assertNotIn("inputs", json.dumps(self.main))
        checkouts = [step for job in self.main["jobs"].values() for step in job["steps"]
                     if step.get("uses", "").startswith("actions/checkout@")]
        self.assertEqual([step["with"].get("ref") for step in checkouts], [None] * len(checkouts))
        # A leftover dispatch branch starts nothing: pushes count on main only.
        triggers = self.main.get("on", self.main.get(True, self.main.get("true")))
        self.assertEqual(set(triggers), {"push", "workflow_dispatch"})
        self.assertEqual(triggers["push"], {"branches": ["main"]})

    def test_release_check_and_workflow_agree_on_names(self):
        script = (ROOT / "scripts/macos_release_source_check.sh").read_text(encoding="utf-8")
        self.assertIn("MAC_MAIN_WORKFLOW=mac-main.yml\n", script)
        self.assertIn(f'"{self.main["jobs"]["verdict"]["name"]}"', script)
        self.assertIn(f'"{self.ci["jobs"]["rust-macos"]["name"]}"', script)


if __name__ == "__main__":
    unittest.main()

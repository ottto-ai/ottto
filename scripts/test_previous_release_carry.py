#!/usr/bin/env python3
"""Synthetic checks of the previous-release carry rules. Never builds or runs
the daemon: the rows and decisions below stand in for a probe report."""
from contextlib import redirect_stdout
import hashlib
from io import StringIO
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from previous_release_carry import (BEGIN_PASS_SOURCE_ONLY, BEGIN_PASS_WITH_INDEX,
                                    FACT_PAGES_OWN_DECISION, FACT_PAGES_READ,
                                    HEAD_DEBT_PARTS, HELD_DEBT_ROW_KINDS,
                                    LOAD_LOCKED_PATH_ONLY, LOAD_LOCKED_WITH_CUSTODY,
                                    REVISION_FRAGMENT_OWNER, ROLLBACK_OPEN_INDEX,
                                    ROLLBACK_OPEN_TEST, ROLLBACK_OPEN_WRITER, SNAPSHOTS,
                                    SOURCE_LOAD, check_per_file_report,
                                    code_only, decode_head, main, per_file_probe,
                                    progress_probe, rollback_open, rollback_open_probe)

FILE = "/synthetic/projects/rich.jsonl"
FILE_KEY = FILE.encode().hex()
DIGEST = "ab" * 32


def head(revision_pages=1, next_revision=2, debt=b"\0" * 15, reduction=b"usage-1",
         usage_commit=b"u" * 32):
    """Logical head bytes in the `encode_head` layout."""
    def entry(collection, pages, commit):
        return (bytes([collection, 1]) + (16).to_bytes(4, "big") + pages.to_bytes(8, "big")
                + pages.to_bytes(8, "big") + commit)

    table = [entry(7, 1, usage_commit), entry(14, 5, b"f" * 32)]
    if revision_pages:
        table.append(entry(13, revision_pages, bytes([revision_pages]) * 32))
    out = (1).to_bytes(4, "big") + bytes([len(table)]) + b"".join(table)
    out += bytes([2, 1]) + next_revision.to_bytes(8, "big") + debt + bytes([1])
    out += (7).to_bytes(4, "big") + reduction
    return out.hex()


def row(kind, value, key=FILE_KEY, position=0, logical_head=None):
    return {
        "kind": kind,
        "key": key,
        "position": position,
        "columns": {"kind": kind, "position": position, "value_digest": f"x'{value[:8]}'",
                    "inline_value": f"x'{value}'"},
        "value": value,
        "head": logical_head,
    }


def chunked(kind, pieces, key=FILE_KEY, position=0):
    """An out-of-line row and its chunk rows, numbered from 0 unless given."""
    numbered = pieces if isinstance(pieces, dict) else dict(enumerate(pieces))
    value = "".join(numbered[n] for n in sorted(numbered))
    owner = row(kind, value, key=key, position=position)
    owner["columns"] = dict(owner["columns"], inline_value=None, chunk_count=len(numbered))
    return owner, [chunk(kind, n, piece, key=key, position=position)
                   for n, piece in sorted(numbered.items())]


def chunk(kind, chunk_no, piece, key=FILE_KEY, position=0):
    return {"kind": kind, "key": key, "position": position, "chunk_no": chunk_no,
            "chunk": piece}


def head_row(**parts):
    logical = head(**parts)
    return row("tail.head", logical, logical_head=logical)


def fact(kind, version, body=b"facts"):
    return (bytes([kind, version]) + body).hex()


PAGES = {"0": fact(0, 1), "3": fact(3, 2), "6": fact(6, 1)}


def rows(**head_parts):
    return [
        head_row(**head_parts),
        row("tail.page.usage_hours", "0101aa"),
        row("tail.page.session_facts", "0001ff"),
        row("tail.revision", "5151", position=1),
    ]


def held_report(after_rows, modes=(), after_chunks=(), before_rows=None, before_chunks=()):
    before = {"facts": {"held": "newer session fact"}, "sealed_offset": 10, "length": 20,
              "rows": before_rows or rows(), "chunks": list(before_chunks)}
    after = {"facts": {"held": "newer session fact"}, "sealed_offset": 10, "length": 20,
             "rows": after_rows, "chunks": list(after_chunks)}
    return {
        "store_refused": False,
        "files": {FILE: {"before": before, "after": after}},
        "read": [FILE] if modes else [],
        "acquisitions": [[FILE, mode] for mode in modes],
    }


def debt_only_rows():
    """What a debt-only write leaves: a new revision row and fragment, and a
    head whose debt summary, revision id and revision membership moved."""
    after = rows(revision_pages=2, next_revision=3, debt=b"\1" + b"\0" * 14)
    after.append(row("tail.revision", "5252", position=2))
    fragment_key = DIGEST + REVISION_FRAGMENT_OWNER.to_bytes(8, "big").hex() + "00" * 8
    after.append(row("tail.frag", "77", key=fragment_key))
    return after


def kept_report(after_pages, modes=("Tail",), sealed_after=20, grew=True, after_rows=None,
                after_chunks=()):
    before = {"facts": {"pages": dict(PAGES)}, "sealed_offset": 10,
              "length": 20 if grew else 10, "rows": rows(), "chunks": []}
    after = {"facts": {"pages": after_pages}, "sealed_offset": sealed_after,
             "length": before["length"], "rows": after_rows or rows(),
             "chunks": list(after_chunks)}
    return {
        "store_refused": False,
        "files": {FILE: {"before": before, "after": after}},
        "read": [FILE] if modes else [],
        "acquisitions": [[FILE, mode] for mode in modes],
    }


def without(pages, slot):
    return {key: value for key, value in pages.items() if key != slot}


class HeldFileRows(unittest.TestCase):
    def test_debt_only_write_passes(self):
        problems, summary = check_per_file_report(held_report(debt_only_rows()))
        self.assertEqual(problems, [])
        self.assertEqual(summary["files_held"], 1)
        # The head, the added revision and its fragment.
        self.assertEqual(summary["debt_rows_changed"], 3)

    def test_money_page_change_fails(self):
        after = debt_only_rows()
        after[1] = row("tail.page.usage_hours", "0101bb")
        problems, _ = check_per_file_report(held_report(after))
        self.assertEqual(len(problems), 1)
        self.assertIn("tail.page.usage_hours", problems[0])

    def test_money_page_removed_or_added_fails(self):
        after = [r for r in debt_only_rows() if r["kind"] != "tail.page.usage_hours"]
        self.assertIn("removed", check_per_file_report(held_report(after))[0][0])
        after = debt_only_rows() + [row("tail.page.requests", "09", position=4)]
        self.assertIn("added", check_per_file_report(held_report(after))[0][0])

    def test_reduction_change_in_head_fails(self):
        after = debt_only_rows()
        after[0] = head_row(revision_pages=2, next_revision=3, reduction=b"usage-2")
        problems, _ = check_per_file_report(held_report(after))
        self.assertEqual(len(problems), 1)
        self.assertIn("rest", problems[0])

    def test_page_membership_change_in_head_fails(self):
        after = debt_only_rows()
        after[0] = head_row(revision_pages=2, usage_commit=b"v" * 32)
        problems, _ = check_per_file_report(held_report(after))
        self.assertEqual(len(problems), 1)
        self.assertIn("membership", problems[0])

    def test_session_fact_page_change_fails(self):
        after = debt_only_rows()
        after[2] = row("tail.page.session_facts", "0001fe")
        self.assertEqual(len(check_per_file_report(held_report(after))[0]), 1)

    def test_other_fragment_owner_fails(self):
        after = debt_only_rows()
        page_owner = (REVISION_FRAGMENT_OWNER - 1).to_bytes(8, "big").hex()
        after.append(row("tail.frag", "88", key=DIGEST + page_owner + "00" * 8))
        problems, _ = check_per_file_report(held_report(after))
        self.assertEqual(len(problems), 1)
        self.assertIn("tail.frag", problems[0])

    def test_kind_names_match_exactly(self):
        after = debt_only_rows() + [row("tail.revision.extra", "01")]
        self.assertEqual(len(check_per_file_report(held_report(after))[0]), 1)

    def test_undecodable_head_must_match_exactly(self):
        after = debt_only_rows()
        after[0] = dict(after[0], head=None)
        self.assertIn("undecoded head", check_per_file_report(held_report(after))[0][0])

    def test_read_of_held_file_fails(self):
        problems, _ = check_per_file_report(held_report(rows(), modes=["Tail"]))
        self.assertIn("read a file it holds", problems[0])

    def test_refused_store_allows_no_debt_write(self):
        report = held_report(debt_only_rows())
        report["store_refused"] = True
        problems, summary = check_per_file_report(report)
        self.assertEqual(summary["files_refused"], 1)
        self.assertEqual(len(problems), 3)


class ChunkRows(unittest.TestCase):
    """Every physical chunk row compares exactly: owner, key, position,
    chunk number and bytes, not only the joined value."""

    def money_rows(self, pieces):
        owner, chunks = chunked("tail.page.usage_hours", pieces)
        stored = rows()
        stored[1] = owner
        return stored, chunks

    def report(self, before_pieces, after_pieces, refused=False):
        before_rows, before_chunks = self.money_rows(before_pieces)
        after_rows, after_chunks = self.money_rows(after_pieces)
        if not refused:
            after_rows = debt_only_rows()
            after_rows[1] = self.money_rows(after_pieces)[0][1]
        report = held_report(after_rows, after_chunks=after_chunks, before_rows=before_rows,
                             before_chunks=before_chunks)
        report["store_refused"] = refused
        return report

    def test_unchanged_chunks_pass(self):
        self.assertEqual(check_per_file_report(self.report(["aa", "bb"], ["aa", "bb"]))[0], [])
        self.assertEqual(
            check_per_file_report(self.report(["aa", "bb"], ["aa", "bb"], refused=True))[0], [])

    def test_renumbered_chunk_with_same_joined_bytes_fails(self):
        for refused in (True, False):
            report = self.report(["aa", "bb"], {0: "aa", 2: "bb"}, refused=refused)
            problems, _ = check_per_file_report(report)
            self.assertTrue(any("chunk numbers [0, 2]" in problem for problem in problems))
            self.assertTrue(any("chunk_no=1: removed" in problem for problem in problems))
            self.assertTrue(any("chunk_no=2: added" in problem for problem in problems))

    def test_moved_chunk_boundary_with_same_joined_bytes_fails(self):
        for refused in (True, False):
            report = self.report(["aabb", "cc"], ["aa", "bbcc"], refused=refused)
            entry = report["files"][FILE]
            self.assertEqual(entry["before"]["rows"][1]["value"], entry["after"]["rows"][1]["value"])
            problems, _ = check_per_file_report(report)
            self.assertTrue(any("chunk_no=0: changed" in problem for problem in problems))
            self.assertTrue(any("chunk_no=1: changed" in problem for problem in problems))

    def test_extra_chunk_under_inline_row_fails(self):
        for kind in ("tail.page.session_facts", "tail.revision"):
            report = held_report(debt_only_rows(), after_chunks=[chunk(kind, 0, "ee")])
            if kind == "tail.revision":
                report["files"][FILE]["after"]["chunks"][0]["position"] = 1
            problems, _ = check_per_file_report(report)
            self.assertTrue(any("under an inline row" in problem for problem in problems), kind)
        report = held_report(rows(), after_chunks=[chunk("tail.page.session_facts", 0, "ee")])
        report["store_refused"] = True
        self.assertTrue(any("under an inline row" in problem
                            for problem in check_per_file_report(report)[0]))

    def test_orphan_chunk_fails(self):
        orphan = chunk("tail.page.requests", 0, "ee", position=9)
        problems, _ = check_per_file_report(held_report(debt_only_rows(), after_chunks=[orphan]))
        self.assertTrue(any("with no owner row" in problem for problem in problems))
        self.assertTrue(any("chunk_no=0: added" in problem for problem in problems))
        grown = kept_report(without(PAGES, "6"), after_chunks=[orphan])
        problems, _ = check_per_file_report(grown)
        self.assertEqual(len(problems), 1)
        self.assertIn("with no owner row", problems[0])

    def test_out_of_line_row_without_chunks_fails(self):
        owner, _ = chunked("tail.page.usage_hours", ["aa", "bb"])
        after = debt_only_rows()
        after[1] = owner
        problems, _ = check_per_file_report(held_report(after))
        self.assertTrue(any("chunk numbers [] do not match" in problem for problem in problems))

    def test_debt_owned_chunk_changes_pass(self):
        fragment_key = DIGEST + REVISION_FRAGMENT_OWNER.to_bytes(8, "big").hex() + "00" * 8
        before_frag, before_frag_chunks = chunked("tail.frag", ["10", "11"], key=fragment_key)
        before_rev, before_rev_chunks = chunked("tail.revision", ["20", "21"], position=1)
        after_frag, after_frag_chunks = chunked("tail.frag", ["12", "13", "14"], key=fragment_key)
        after_rev, after_rev_chunks = chunked("tail.revision", ["22", "23"], position=1)
        before_rows = rows()
        before_rows[3] = before_rev
        after_rows = debt_only_rows()
        after_rows[3] = after_rev
        after_rows[-1] = after_frag
        report = held_report(after_rows, before_rows=before_rows + [before_frag],
                             before_chunks=before_frag_chunks + before_rev_chunks,
                             after_chunks=after_frag_chunks + after_rev_chunks)
        problems, summary = check_per_file_report(report)
        self.assertEqual(problems, [])
        # Head, two revision rows, the fragment row and their five changed chunks.
        self.assertEqual(summary["debt_rows_changed"], 9)
        report["store_refused"] = True
        self.assertTrue(any("chunk tail.frag" in problem
                            for problem in check_per_file_report(report)[0]))

    def test_debt_exception_does_not_cover_other_owners_chunks(self):
        report = self.report(["aa", "bb"], ["aa", "bc"])
        problems, _ = check_per_file_report(report)
        self.assertTrue(any("chunk tail.page.usage_hours" in problem and "chunk_no=1: changed"
                            in problem for problem in problems))


class KeptFile(unittest.TestCase):
    def test_tail_read_dropping_the_skipped_fact_passes(self):
        after_rows = rows()
        after_rows[1] = row("tail.page.usage_hours", "0202aa")
        problems, summary = check_per_file_report(
            kept_report(without(PAGES, "6"), after_rows=after_rows))
        self.assertEqual(problems, [])
        self.assertEqual(summary["files_kept"], 1)
        self.assertEqual(summary["skipped_fact_pages_dropped"], 1)

    def test_keeping_the_skipped_fact_passes(self):
        self.assertEqual(check_per_file_report(kept_report(dict(PAGES)))[0], [])

    def test_other_dropped_page_fails(self):
        problems, _ = check_per_file_report(kept_report(without(PAGES, "3")))
        self.assertEqual(problems, [f"{Path(FILE).name}: dropped session-fact page 3 "
                                    "(kind, version (3, 2))"])

    def test_other_version_of_kind_six_fails(self):
        report = kept_report(without(PAGES, "6"))
        report["files"][FILE]["before"]["facts"]["pages"]["6"] = fact(6, 2)
        self.assertIn("dropped session-fact page 6",
                      check_per_file_report(report)[0][0])

    def test_changed_or_added_page_fails(self):
        changed = dict(PAGES, **{"0": fact(0, 1, b"other")})
        self.assertIn("changed session-fact page 0", check_per_file_report(kept_report(changed))[0][0])
        added = dict(PAGES, **{"7": fact(7, 1)})
        self.assertIn("added session-fact page 7", check_per_file_report(kept_report(added))[0][0])

    def test_full_read_fails(self):
        problems, _ = check_per_file_report(
            kept_report(without(PAGES, "6"), modes=("Full(StateMissing)",)))
        self.assertTrue(any("read in full" in problem for problem in problems))
        self.assertTrue(any("not read by Tail" in problem for problem in problems))

    def test_grown_file_must_progress(self):
        problems, _ = check_per_file_report(kept_report(dict(PAGES), modes=()))
        self.assertTrue(any("not read by Tail" in problem for problem in problems))
        problems, _ = check_per_file_report(kept_report(dict(PAGES), sealed_after=10))
        self.assertTrue(any("did not progress" in problem for problem in problems))

    def test_quiet_file_changes_no_more_than_a_held_file(self):
        report = kept_report(dict(PAGES), modes=(), sealed_after=10, grew=False,
                             after_rows=debt_only_rows())
        self.assertEqual(check_per_file_report(report)[0], [])
        money = debt_only_rows()
        money[1] = row("tail.page.usage_hours", "0101bb")
        report = kept_report(dict(PAGES), modes=(), sealed_after=10, grew=False, after_rows=money)
        self.assertEqual(len(check_per_file_report(report)[0]), 1)

    def test_held_after_scan_fails(self):
        report = kept_report(dict(PAGES))
        report["files"][FILE]["after"]["facts"] = {"held": "newer session fact"}
        self.assertIn("held after the scan", check_per_file_report(report)[0][0])


INDEX_FIXTURE = ("    pub(crate) fn begin_pass(&self, source: SnapshotSource, state_dir: &Path, "
                 "index_path: &Path) {\n")
SOURCE_ONLY_FIXTURE = "    pub(crate) fn begin_pass(&self, source: SnapshotSource) {\n"
CUSTODY_RUNTIME = ("pub(in super::super) fn load_locked(\n    path: &Path,\n    _importable: bool,\n"
                   "    custody: bool,\n) -> Result<(ScanIndex, super::super::LoadOrigin)> {\n")
PATH_ONLY_RUNTIME = ("pub(in super::super) fn load_locked(\n    path: &Path,\n"
                     ") -> Result<Option<(ScanIndex, super::super::LoadOrigin)>> {\n")
# SHA-256 of the probes main built before the signature choice (d579dd23^ = 880dda84):
# a previous release with the original signatures must still get exactly these bytes.
MAIN_PER_FILE_READ = "29e01d44ac54719a67c3741802ae5f37d1e2cc694ad8f32301020f14b8ea44d1"
MAIN_PER_FILE_OWN = "8ea145a39bace764ee485eede5345407b3dcd7f1de8cf0687dd645c908430093"
MAIN_PROGRESS = "34a44208e7062fdad4242889405448c7363ec8d9f9af2148110913e15bf9bc85"
# The signatures as released, with their doc comments: 0.1.271 (the same as
# 0.1.268) and 0.1.272. SHA-256 of the 0.1.272 probes as #216 built them (780a223b).
RELEASE_0_1_271_FIXTURE = (
    "    /// Begins this owner's pass, as the daemon does before a scan.\n"
    "    /// `state_dir` holds the index and the single-writer lock.\n"
    "    pub(crate) fn begin_pass(&self, source: SnapshotSource, state_dir: &Path, "
    "index_path: &Path) {\n"
    "        begin_source_pass(&self.cache, state_dir, source, index_path);\n    }\n")
RELEASE_0_1_271_RUNTIME = (
    "/// Caller owns CheckpointLock, before missing-root validation or v1 decode.\n"
    "/// The returned flag says the caller's decoded legacy graph must import.\n"
    "pub(in super::super) fn load_locked(\n    path: &Path,\n    _importable: bool,\n"
    "    custody: bool,\n) -> Result<(Option<ScanIndex>, bool)> {\n"
    "    // Unbound paths and sources outside `v2_on` never probe the store.\n")
RELEASE_0_1_272_FIXTURE = (
    "    /// Begins this owner's pass, as the daemon does before a scan.\n"
    "    pub(crate) fn begin_pass(&self, source: SnapshotSource) {\n"
    "        begin_source_pass(&self.cache, source);\n    }\n")
RELEASE_0_1_272_RUNTIME = (
    "/// Caller owns CheckpointLock. A bound route always returns native custody.\n"
    "pub(in super::super) fn load_locked(\n    path: &Path,\n"
    ") -> Result<Option<(ScanIndex, super::super::LoadOrigin)>> {\n"
    "    binding(path)\n        .map(|binding| load_with_custody(path, &binding))\n"
    "        .transpose()\n}\n")
RELEASE_0_1_272_PER_FILE_READ = "ef6b40dfc379b0d73f2fc8738a7b83b5dc6df8f09dc9e9733f2a29b8f0a64b5c"
RELEASE_0_1_272_PER_FILE_OWN = "7ab739c3a38a0ab73b30f3a80cd6500f601009e40d535e995669f7297ebc1306"
RELEASE_0_1_272_PROGRESS = "6ad021f89d43fd69e99d6efd196a37f4e555985d569e30c6d4cfeb810e4f94ed"
OLD_BEGIN_PASS = ("fn begin_pass(&self, source: SnapshotSource, state_dir: &Path, "
                  "index_path: &Path)")
OLD_LOAD_LOCKED = "fn load_locked(path: &Path, _importable: bool, custody: bool)"


def write(old, relative, text):
    path = old / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def fixture(old, text):
    write(old, "crates/ottto-service/src/snapshots/e2_pipeline_scan_fixture.rs", text)


def runtime(old, text):
    write(old, "crates/ottto-service/src/snapshots/state_v2/runtime.rs", text)


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


class RollbackOpen(unittest.TestCase):
    previous = "a" * 40
    load_signature = ("pub(crate) fn load_for_snapshot_source_with_origin(\n"
                      "    path: &Path,\n    source: SnapshotSource,\n")
    receipt = f"ROLLBACK_OPEN previous={previous} refusals=0"
    marker = "ROLLBACK_OPEN_FIXTURE_WRITTEN"
    one_passed = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured\n"
    zero_passed = "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured\n"
    contents = {ROLLBACK_OPEN_INDEX: "fence",
                Path(str(ROLLBACK_OPEN_INDEX) + ".v2.sqlite"): "db",
                Path("manifest.json"): "manifest"}

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.old = self.root / "old"
        write(self.old, SOURCE_LOAD, self.load_signature + ") {}")
        write(self.old, SNAPSHOTS, "// previous snapshot module\n")
        for tree in (self.root, self.old):
            write(tree, "rust-toolchain.toml", '[toolchain]\nchannel = "stable"\n')
        self.fixture_contents = self.contents.copy()
        self.writer_output = self.writer_report(self.marker)
        self.probe_output = self.receipt + "\n" + self.one_passed
        self.probe_returncode = 0
        self.archive = self.enterContext(patch("previous_release_carry.archive_previous",
                                               return_value=self.old))
        self.subprocess_run = self.enterContext(patch("previous_release_carry.subprocess.run",
                                                     side_effect=self.cargo_result))
        self.stdout = self.enterContext(redirect_stdout(StringIO()))

    def writer_report(self, captured):
        return (f"running 1 test\ntest {ROLLBACK_OPEN_WRITER} ... ok\n\nsuccesses:\n\n"
                f"---- {ROLLBACK_OPEN_WRITER} stdout ----\n{captured}\n\n"
                f"successes:\n    {ROLLBACK_OPEN_WRITER}\n\n" + self.one_passed)

    def cargo_result(self, args, *, cwd, env, **kwargs):
        self.assertEqual(args[:6], ["cargo", "test", "-p", "ottto-service", "--lib", "--locked"])
        fixture = Path(env["OTTTO_ROLLBACK_OPEN_DIR"])
        if cwd == self.root:
            self.assertEqual(args[6:], [ROLLBACK_OPEN_WRITER, "--", "--show-output",
                                        "--test-threads=1", "--ignored", "--exact"])
            for path, content in self.fixture_contents.items():
                write(fixture, path, content)
            return subprocess.CompletedProcess(args, 0, stdout=self.writer_output)
        self.assertEqual(cwd, self.old)
        self.assertEqual(args[6:], [ROLLBACK_OPEN_TEST, "--", "--nocapture",
                                    "--test-threads=1", "--exact"])
        self.assertEqual(fixture, self.root / "rollback-copy")
        for path, content in self.contents.items():
            self.assertEqual((fixture / path).read_text(), content)
        self.assertIn(self.receipt, (self.old / SNAPSHOTS).read_text())
        return subprocess.CompletedProcess(args, self.probe_returncode, stdout=self.probe_output)

    def test_probe_binds_both_release_signatures(self):
        for support in ("", "    support_dir: &Path,\n"):
            with self.subTest(support=support), tempfile.TemporaryDirectory() as tmp:
                old = Path(tmp)
                write(old, SOURCE_LOAD, self.load_signature + support
                      + ") -> Result<(Self, ScanIndexLoadOrigin)> {")
                probe = rollback_open_probe(old, self.previous)
                self.assertEqual('&root.join("support")' in probe, bool(support))
                self.assertIn(ROLLBACK_OPEN_INDEX.as_posix(), probe)
                self.assertIn(self.receipt, probe)

    def test_probe_requires_one_supported_load_declaration(self):
        write(self.old, SOURCE_LOAD, "fn another_load() {}\n")
        with self.assertRaisesRegex(RuntimeError, "has 0 declarations of known signatures"):
            rollback_open_probe(self.old, self.previous)

    def test_zero_writer_tests_fail_before_archiving(self):
        self.writer_output = self.zero_passed
        with self.assertRaisesRegex(RuntimeError, "ignored fixture writer .*expected exactly 1"):
            rollback_open(self.root, self.root, self.previous)
        self.archive.assert_not_called()

    def test_writer_requires_one_standalone_marker_in_its_test_output(self):
        outputs = {
            "missing": self.writer_report("wrote fixture"),
            "duplicate": self.writer_report(f"{self.marker}\n{self.marker}"),
            "embedded": self.writer_report(f"diagnostic: {self.marker}"),
            "outside test": f"{self.marker}\n" + self.writer_report("wrote fixture"),
            "wrong test": self.writer_report(self.marker).replace(
                f"---- {ROLLBACK_OPEN_WRITER} stdout ----", "---- another_test stdout ----"),
        }
        for index, (case, output) in enumerate(outputs.items()):
            with self.subTest(case=case):
                scratch = self.root / f"marker-{index}"
                scratch.mkdir()
                self.writer_output = output
                with self.assertRaisesRegex(RuntimeError, f"expected one {self.marker} line"):
                    rollback_open(self.root, scratch, self.previous)
        self.archive.assert_not_called()

    def test_writer_requires_nonempty_fixture_files(self):
        for index, path in enumerate(self.contents):
            for missing in (True, False):
                with self.subTest(path=path, missing=missing):
                    scratch = self.root / f"fixture-{index}-{missing}"
                    scratch.mkdir()
                    self.fixture_contents = self.contents.copy()
                    if missing:
                        del self.fixture_contents[path]
                    else:
                        self.fixture_contents[path] = ""
                    with self.assertRaisesRegex(RuntimeError, "fixture writer did not leave") as error:
                        rollback_open(self.root, scratch, self.previous)
                    self.assertTrue(str(error.exception).endswith(str(path)))
        self.archive.assert_not_called()

    def test_probe_gets_copy_and_passes_with_one_receipt(self):
        rollback_open(self.root, self.root, self.previous)
        self.archive.assert_called_once_with(self.root, self.root, self.previous)
        self.assertEqual(self.subprocess_run.call_count, 2)

    def test_zero_probe_tests_fail_even_with_receipt(self):
        self.probe_output = self.receipt + "\n" + self.zero_passed
        with self.assertRaisesRegex(RuntimeError, f"{ROLLBACK_OPEN_TEST}: expected exactly 1"):
            rollback_open(self.root, self.root, self.previous)

    def test_probe_panic_fails_even_with_receipt(self):
        self.probe_output = self.receipt + "\nthread panicked\ntest result: FAILED.\n"
        self.probe_returncode = 101
        with self.assertRaises(subprocess.CalledProcessError) as error:
            rollback_open(self.root, self.root, self.previous)
        self.assertEqual(error.exception.returncode, 101)

    def assert_invalid_receipt(self, output):
        self.probe_output = output + self.one_passed
        with self.assertRaisesRegex(RuntimeError, "expected one receipt line"):
            rollback_open(self.root, self.root, self.previous)

    def test_probe_receipt_cannot_be_missing(self):
        self.assert_invalid_receipt("")

    def test_probe_receipt_cannot_be_embedded(self):
        self.assert_invalid_receipt(f"prefix {self.receipt}\n")

    def test_probe_receipt_cannot_be_duplicated(self):
        self.assert_invalid_receipt(f"{self.receipt}\n{self.receipt}\n")

    def test_main_rollback_open_skips_ordinary_carry(self):
        env = {"GITHUB_ACTIONS": "true", "RUNNER_OS": "Linux", "TMPDIR": str(self.root)}
        args = ["carry", "--previous", self.previous, "--tree", str(self.root), "--rollback-open"]
        with (patch.dict(os.environ, env, clear=True), patch("sys.argv", args),
              patch("previous_release_carry.rollback_open") as opened,
              patch("previous_release_carry.barriers") as ordinary):
            main()
        opened.assert_called_once()
        repo, scratch, previous = opened.call_args.args
        self.assertEqual((repo, previous), (self.root, self.previous))
        self.assertEqual(scratch.parent, self.root)
        ordinary.assert_not_called()
        self.archive.assert_not_called()
        self.subprocess_run.assert_not_called()
        self.assertIn("skipping ordinary carry", self.stdout.getvalue())


class Contract(unittest.TestCase):
    def test_named_exclusions(self):
        self.assertEqual(HELD_DEBT_ROW_KINDS, ("tail.revision",))
        self.assertEqual(REVISION_FRAGMENT_OWNER, 15)
        self.assertEqual(HEAD_DEBT_PARTS,
                         ("next_revision_id", "debt_summary", "revision_membership"))

    def test_head_parts(self):
        parts = decode_head(head())
        self.assertEqual(parts["rest"], ((7).to_bytes(4, "big") + b"usage-1").hex())
        self.assertEqual(sorted(parts["membership"]), [7, 14])
        self.assertIsNotNone(parts["revision_membership"])
        with self.assertRaises(ValueError):
            decode_head(head()[:40])

    def test_probe_uses_the_previous_release_decision(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = Path(tmp)
            fixture(old, SOURCE_ONLY_FIXTURE)
            probe, classifier = per_file_probe(old)
            self.assertEqual(classifier, "read_fact_page")
            self.assertIn(FACT_PAGES_READ, probe)
            load = old / "crates/ottto-service/src/snapshots/tail_source/load.rs"
            load.parent.mkdir(parents=True)
            load.write_text("pub(super) fn check_fact_tags(\n")
            probe, classifier = per_file_probe(old)
            self.assertEqual(classifier, "check_fact_tags")
            self.assertIn(FACT_PAGES_OWN_DECISION, probe)
            self.assertNotIn("__FACT_PAGES__", probe)

    def test_probe_begins_the_pass_the_previous_release_way(self):
        for text, call, other in ((INDEX_FIXTURE, BEGIN_PASS_WITH_INDEX, BEGIN_PASS_SOURCE_ONLY),
                                  (SOURCE_ONLY_FIXTURE, BEGIN_PASS_SOURCE_ONLY,
                                   BEGIN_PASS_WITH_INDEX)):
            with tempfile.TemporaryDirectory() as tmp:
                old = Path(tmp)
                fixture(old, text)
                probe, _ = per_file_probe(old)
                self.assertIn(call, probe)
                self.assertNotIn(other, probe)
                self.assertNotIn("__BEGIN_PASS__", probe)
                # The completed index is still saved for the target to read.
                self.assertEqual(probe.count(".save(&manifest.index_path)"), 2)

    def test_original_signatures_build_mains_exact_probes(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = Path(tmp)
            fixture(old, INDEX_FIXTURE)
            runtime(old, CUSTODY_RUNTIME)
            probe, _ = per_file_probe(old)
            self.assertEqual(digest(probe), MAIN_PER_FILE_READ)
            write(old, "crates/ottto-service/src/snapshots/tail_source/load.rs",
                  "pub(super) fn check_fact_tags(\n")
            probe, _ = per_file_probe(old)
            self.assertEqual(digest(probe), MAIN_PER_FILE_OWN)
            self.assertEqual(digest(progress_probe(old)), MAIN_PROGRESS)

    def test_progress_probe_opens_the_store_the_previous_release_way(self):
        for text, call, other in ((CUSTODY_RUNTIME, LOAD_LOCKED_WITH_CUSTODY, LOAD_LOCKED_PATH_ONLY),
                                  (PATH_ONLY_RUNTIME, LOAD_LOCKED_PATH_ONLY,
                                   LOAD_LOCKED_WITH_CUSTODY)):
            with tempfile.TemporaryDirectory() as tmp:
                old = Path(tmp)
                runtime(old, text)
                probe = progress_probe(old)
                self.assertIn(call, probe)
                self.assertNotIn(other, probe)
                self.assertNotIn("__LOAD_LOCKED__", probe)
                # Both refusal checks stay.
                self.assertIn("Hold::NewerSchema", probe)
                self.assertIn("assert!(changed.is_empty()", probe)

    def test_parameter_names_do_not_decide_the_form(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = Path(tmp)
            fixture(old, "    pub(crate) fn begin_pass(&self, src: SnapshotSource) {\n")
            runtime(old, "pub(in super::super) fn load_locked(\n    p: &Path,\n    a: bool,\n"
                         "    b: bool,\n) -> Result<(ScanIndex, LoadOrigin)> {\n")
            probe, _ = per_file_probe(old)
            self.assertIn(BEGIN_PASS_SOURCE_ONLY, probe)
            self.assertIn(LOAD_LOCKED_WITH_CUSTODY, progress_probe(old))

    def test_unknown_or_missing_begin_pass_fails(self):
        for text in (None, "pub(crate) fn begin_pass(&self, source: SnapshotSource, depth: u8) {\n",
                     INDEX_FIXTURE + SOURCE_ONLY_FIXTURE):
            with tempfile.TemporaryDirectory() as tmp:
                old = Path(tmp)
                if text is not None:
                    fixture(old, text)
                with self.assertRaises(RuntimeError):
                    per_file_probe(old)

    def test_unknown_or_missing_load_locked_fails(self):
        for text in (None, "fn load_locked(path: &Path, custody: bool) {\n",
                     CUSTODY_RUNTIME + PATH_ONLY_RUNTIME):
            with tempfile.TemporaryDirectory() as tmp:
                old = Path(tmp)
                if text is not None:
                    runtime(old, text)
                with self.assertRaises(RuntimeError):
                    progress_probe(old)


    def test_released_signatures_build_the_same_probes(self):
        for fixture_text, runtime_text, digests in (
                (RELEASE_0_1_271_FIXTURE, RELEASE_0_1_271_RUNTIME,
                 (MAIN_PER_FILE_READ, MAIN_PER_FILE_OWN, MAIN_PROGRESS)),
                (RELEASE_0_1_272_FIXTURE, RELEASE_0_1_272_RUNTIME,
                 (RELEASE_0_1_272_PER_FILE_READ, RELEASE_0_1_272_PER_FILE_OWN,
                  RELEASE_0_1_272_PROGRESS))):
            with tempfile.TemporaryDirectory() as tmp:
                old = Path(tmp)
                fixture(old, fixture_text)
                runtime(old, runtime_text)
                read = digest(per_file_probe(old)[0])
                write(old, "crates/ottto-service/src/snapshots/tail_source/load.rs",
                      "pub(super) fn check_fact_tags(\n")
                self.assertEqual((read, digest(per_file_probe(old)[0]),
                                  digest(progress_probe(old))), digests)

    def test_quoted_or_commented_signatures_never_count(self):
        old_begin = f"    // pub(crate) {OLD_BEGIN_PASS} {{\n"
        old_load = f"/* Was:\n{OLD_LOAD_LOCKED} -> Result<()> {{\n*/\n"
        for fixture_text, runtime_text in (
                # A commented-out old signature next to the real new one.
                (old_begin + SOURCE_ONLY_FIXTURE, old_load + PATH_ONLY_RUNTIME),
                # A doc comment quoting the old signature.
                (f"    /// Replaces `{OLD_BEGIN_PASS}`.\n" + SOURCE_ONLY_FIXTURE,
                 f"//! The old `{OLD_LOAD_LOCKED}` is gone.\n" + PATH_ONLY_RUNTIME),
                # A nested block comment around the old signature.
                (f"/* a /* b */ {OLD_BEGIN_PASS} */\n" + SOURCE_ONLY_FIXTURE,
                 f"/* a /* b */ {OLD_LOAD_LOCKED} */\n" + PATH_ONLY_RUNTIME),
                # The old signature quoted in a string.
                (f'const A: &str = "{OLD_BEGIN_PASS}";\n' + SOURCE_ONLY_FIXTURE,
                 f'const B: &str = r#"{OLD_LOAD_LOCKED}"#;\n' + PATH_ONLY_RUNTIME),
                # A string holding a comment opener does not hide the declaration.
                ('const A: &str = "/*";\n' + SOURCE_ONLY_FIXTURE + 'const B: &str = "*/";\n',
                 "const C: char = '\"';\n" + PATH_ONLY_RUNTIME + 'const D: &str = "\\"//";\n'),
                ('const A: &str = r#"" /*"#;\n' + SOURCE_ONLY_FIXTURE + "/* end */\n",
                 "const B: &[u8] = br##\"\"# /*\"##;\n" + PATH_ONLY_RUNTIME + "/* end */\n")):
            with tempfile.TemporaryDirectory() as tmp:
                old = Path(tmp)
                fixture(old, fixture_text)
                runtime(old, runtime_text)
                self.assertIn(BEGIN_PASS_SOURCE_ONLY, per_file_probe(old)[0])
                self.assertIn(LOAD_LOCKED_PATH_ONLY, progress_probe(old))
        # Only commented signatures: nothing is declared.
        with tempfile.TemporaryDirectory() as tmp:
            old = Path(tmp)
            fixture(old, old_begin)
            runtime(old, old_load)
            with self.assertRaises(RuntimeError):
                per_file_probe(old)
            with self.assertRaises(RuntimeError):
                progress_probe(old)

    def test_code_only_blanks_comments_and_empties_literals(self):
        self.assertEqual(code_only('a("//", \'"\', &\'b x) // y\nc /* d /* e */\n f */ g'),
                         'a("", "", &\'b x)  \nc   g')
        self.assertEqual(code_only('h(r#"a"b"#, b\'/\') /* open'), 'h("", "")  ')

    def test_two_declarations_of_one_form_fail(self):
        for text, call in ((SOURCE_ONLY_FIXTURE, per_file_probe),
                           (PATH_ONLY_RUNTIME, progress_probe)):
            with tempfile.TemporaryDirectory() as tmp:
                old = Path(tmp)
                doubled = '#[cfg(test)]\n' + text + '#[cfg(not(test))]\n' + text
                if call is per_file_probe:
                    fixture(old, doubled)
                else:
                    runtime(old, doubled)
                with self.assertRaisesRegex(RuntimeError, "has 2 declarations"):
                    call(old)


if __name__ == "__main__":
    unittest.main()

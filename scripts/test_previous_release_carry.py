#!/usr/bin/env python3
"""Synthetic checks of the previous-release carry rules. Never builds or runs
the daemon: the rows and decisions below stand in for a probe report."""
from pathlib import Path
import tempfile
import unittest

from previous_release_carry import (FACT_PAGES_OWN_DECISION, FACT_PAGES_READ,
                                    HEAD_DEBT_PARTS, HELD_DEBT_ROW_KINDS,
                                    REVISION_FRAGMENT_OWNER, check_per_file_report,
                                    decode_head, per_file_probe)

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


def held_report(after_rows, modes=()):
    before = {"facts": {"held": "newer session fact"}, "sealed_offset": 10, "length": 20,
              "rows": rows()}
    after = {"facts": {"held": "newer session fact"}, "sealed_offset": 10, "length": 20,
             "rows": after_rows}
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


def kept_report(after_pages, modes=("Tail",), sealed_after=20, grew=True, after_rows=None):
    before = {"facts": {"pages": dict(PAGES)}, "sealed_offset": 10,
              "length": 20 if grew else 10, "rows": rows()}
    after = {"facts": {"pages": after_pages}, "sealed_offset": sealed_after,
             "length": before["length"], "rows": after_rows or rows()}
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


if __name__ == "__main__":
    unittest.main()

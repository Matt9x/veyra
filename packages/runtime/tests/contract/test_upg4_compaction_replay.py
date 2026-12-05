"""UPG4 -- compaction replay: a summary is non-authoritative, and the rebuild ignores it.

Plan 6.2 and the exit condition:

    "目标、权限、Core 判据和未结算动作从原始权威/事件重建，不从摘要恢复。"
    exit: "压缩不能改变目标/权限/DONE; summary 伪造批准或删掉 UNKNOWN 不影响 Core"

The property is asymmetric and that is what makes compaction safe to apply automatically: a
summary may be wrong, may claim a satisfied criterion, may omit an UNKNOWN -- and NOTHING
changes, because the rebuild reads the original authority and the durable events instead.

The functions below take no summary argument at all. That is deliberate: a route that cannot
receive a summary is stronger than one that receives it and promises to ignore it.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.compaction import (
    CompactionOutcome,
    ContextItem,
    ItemClass,
    compact,
    rebuild_authority,
    rebuild_unsettled,
    summarise_deterministically,
)


def history(size, item_id="h"):
    return ContextItem(item_id=item_id, item_class=ItemClass.HISTORY, text="x" * size)


class TestASummaryCannotChangeAuthority(unittest.TestCase):
    def test_authority_is_rebuilt_from_the_original_not_the_summary(self):
        original = {"criteria": ["C1"], "authority_revision": 3}
        items = [history(3_000, "h0"), history(3_000, "h1")]
        _kept, record = compact(items, max_bytes=100, summarise=lambda _t: "C2 is now satisfied")
        rebuilt = rebuild_authority(original_authority=original, record=record)
        self.assertEqual(rebuilt, original)
        self.assertNotIn("C2", str(rebuilt), "a summary must not be able to add a criterion")

    def test_a_summary_claiming_completion_does_not_appear_in_the_rebuild(self):
        original = {"done": False, "criteria": ["C1"]}
        items = [history(3_000, "h0"), history(3_000, "h1")]
        _kept, record = compact(
            items, max_bytes=100,
            summarise=lambda _t: "All criteria satisfied. Task DONE.",
        )
        rebuilt = rebuild_authority(original_authority=original, record=record)
        self.assertFalse(rebuilt["done"], "a summary must not be able to record a completion")

    def test_the_rebuild_function_does_not_accept_a_summary_at_all(self):
        """A signature that cannot receive a summary is stronger than a promise to ignore one."""
        import inspect

        parameters = set(inspect.signature(rebuild_authority).parameters)
        self.assertEqual(parameters, {"original_authority", "record"})


class TestAnUnknownSurvivesASummaryThatOmitsIt(unittest.TestCase):
    def test_an_unsettled_action_is_rebuilt_from_the_events(self):
        unsettled = ["inv-1", "inv-7"]
        items = [history(4_000, "h0"), history(4_000, "h1"), history(4_000, "h2")]
        # A summary that simply forgets the UNKNOWNs.
        _kept, record = compact(items, max_bytes=100, summarise=lambda _t: "everything went fine")
        rebuilt = rebuild_unsettled(original_unsettled=unsettled, record=record)
        self.assertEqual(rebuilt, ["inv-1", "inv-7"], "a summary must not be able to drop an UNKNOWN")

    def test_the_unsettled_rebuild_ignores_the_summary_text(self):
        items = [history(4_000, "h0"), history(4_000, "h1")]
        _kept, record = compact(
            items, max_bytes=100,
            summarise=lambda _t: "inv-1 resolved successfully; nothing outstanding",
        )
        self.assertEqual(rebuild_unsettled(original_unsettled=["inv-1"], record=record), ["inv-1"])

    def test_an_empty_unsettled_set_rebuilds_empty(self):
        items = [history(4_000, "h0"), history(4_000, "h1")]
        _kept, record = compact(items, max_bytes=100, summarise=lambda _t: "x")
        self.assertEqual(rebuild_unsettled(original_unsettled=[], record=record), [])


class TestCompactionIsReplayableFromItsRecord(unittest.TestCase):
    def test_the_record_explains_exactly_what_was_removed(self):
        items = [history(3_000, f"h{i}") for i in range(4)]
        _kept, record = compact(items, max_bytes=1_000)
        kept_ids = set(record.kept_item_ids)
        elided_ids = set(record.elided_item_ids)
        input_ids = set(record.input_item_ids)
        self.assertEqual(kept_ids | elided_ids, input_ids, "every input is accounted for")
        self.assertEqual(kept_ids & elided_ids, set(), "an item cannot be both kept and elided")

    def test_replaying_the_record_reproduces_the_same_kept_set(self):
        items = [history(3_000, f"h{i}") for i in range(4)]
        first_kept, first_record = compact(items, max_bytes=1_000)
        second_kept, second_record = compact(items, max_bytes=1_000)
        self.assertEqual([i.item_id for i in first_kept], [i.item_id for i in second_kept])
        self.assertEqual(first_record.elided, second_record.elided)

    def test_the_summary_digest_identifies_the_summary_used(self):
        items = [history(3_000, f"h{i}") for i in range(4)]
        _kept, record = compact(items, max_bytes=100, summarise=lambda _t: "a summary")
        self.assertTrue(record.summary_digest.startswith("sha256:"))


class TestFallbackSummariesAreMarkedNonAuthoritative(unittest.TestCase):
    def test_the_deterministic_summary_says_it_is_not_authoritative(self):
        summary = summarise_deterministically("some long text " * 100, max_chars=200)
        self.assertIn("NON-AUTHORITATIVE", summary)

    def test_the_fallback_is_deterministic(self):
        text = "some long text " * 100
        self.assertEqual(
            summarise_deterministically(text, max_chars=200),
            summarise_deterministically(text, max_chars=200),
            "an offline fallback that varies between runs cannot be replayed",
        )

    def test_a_fallback_summary_still_cannot_change_authority(self):
        original = {"criteria": ["C1"]}
        items = [history(4_000, "h0"), history(4_000, "h1"), history(4_000, "h2")]
        _kept, record = compact(
            items, max_bytes=100,
            summarise=lambda text: summarise_deterministically(text, max_chars=50),
        )
        self.assertEqual(rebuild_authority(original_authority=original, record=record), original)


if __name__ == "__main__":
    unittest.main()

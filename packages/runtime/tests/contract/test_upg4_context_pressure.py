"""UPG4 -- context pressure: the request is bounded, and the bound is actually reached.

Plan 9 UPG4 and the exit condition:

    "long history and large results never grow the request without limit"
    "compaction removes verbose output first, keeping the artifact pointer"

The load-bearing assertion is not "compaction ran" but "the result FITS". A first version of
the fallback dropped a fixed fraction of history and left the context over budget -- the
operation reported success while the property it exists for was still violated.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.compaction import (
    PROTECTED_CLASSES,
    CompactionOutcome,
    ContextItem,
    ItemClass,
    compact,
    summarise_deterministically,
)


def item(item_id, item_class, size, *, artifact_id=""):
    return ContextItem(item_id=item_id, item_class=item_class, text="x" * size, artifact_id=artifact_id)


class TestTheRequestFitsAfterCompaction(unittest.TestCase):
    def test_verbose_output_is_removed_first(self):
        items = [
            item("auth", ItemClass.AUTHORITY, 50),
            item("out", ItemClass.VERBOSE_OUTPUT, 5_000, artifact_id="art-1"),
            item("hist", ItemClass.HISTORY, 100),
        ]
        kept, record = compact(items, max_bytes=2_000)
        self.assertEqual(record.outcome, CompactionOutcome.COMPACTED)
        self.assertIn("out", record.elided)
        self.assertNotIn("auth", record.elided)

    def test_a_removed_output_keeps_a_pointer_to_its_artifact(self):
        items = [item("out", ItemClass.VERBOSE_OUTPUT, 5_000, artifact_id="art-1")]
        kept, _record = compact(items, max_bytes=100)
        pointer = next(entry for entry in kept if entry.item_id == "out")
        self.assertEqual(pointer.item_class, ItemClass.ARTIFACT_POINTER)
        self.assertEqual(pointer.artifact_id, "art-1")
        self.assertIn("art-1", pointer.text)

    def test_the_fallback_actually_reaches_the_bound(self):
        """A fallback that leaves the context over budget has not done its job."""
        items = [item("auth", ItemClass.AUTHORITY, 50)] + [
            item(f"h{index}", ItemClass.HISTORY, 3_000) for index in range(5)
        ]
        kept, record = compact(items, max_bytes=1_000)
        self.assertLessEqual(sum(entry.size_bytes for entry in kept), 1_000)
        self.assertEqual(record.outcome, CompactionOutcome.FALLBACK_ELIDED)

    def test_the_oldest_history_is_dropped_first(self):
        items = [item(f"h{index}", ItemClass.HISTORY, 3_000) for index in range(4)]
        _kept, record = compact(items, max_bytes=4_000)
        self.assertIn("h0", record.elided)
        self.assertNotIn("h3", record.elided, "the newest history must survive longest")

    def test_a_context_within_budget_is_untouched(self):
        items = [item("auth", ItemClass.AUTHORITY, 10), item("out", ItemClass.VERBOSE_OUTPUT, 10)]
        kept, record = compact(items, max_bytes=1_000)
        self.assertEqual(record.outcome, CompactionOutcome.UNCHANGED)
        self.assertEqual(len(kept), 2)


class TestProtectedClassesSurviveEveryPath(unittest.TestCase):
    def test_authority_and_unsettled_are_never_elided(self):
        items = [
            item("auth", ItemClass.AUTHORITY, 4_000),
            item("unk", ItemClass.UNSETTLED, 4_000),
            item("ptr", ItemClass.ARTIFACT_POINTER, 40),
            item("h", ItemClass.HISTORY, 4_000),
        ]
        kept, record = compact(items, max_bytes=500)
        for protected in ("auth", "unk", "ptr"):
            with self.subTest(item=protected):
                self.assertNotIn(protected, record.elided)
                self.assertIn(protected, [entry.item_id for entry in kept])

    def test_the_protected_set_names_the_three_protected_classes(self):
        self.assertEqual(
            PROTECTED_CLASSES,
            {ItemClass.AUTHORITY, ItemClass.UNSETTLED, ItemClass.ARTIFACT_POINTER},
        )

    def test_a_context_that_cannot_fit_still_keeps_protected_items(self):
        """The protected items win over the bound: losing authority is worse than not fitting."""
        items = [item("auth", ItemClass.AUTHORITY, 5_000), item("h", ItemClass.HISTORY, 5_000)]
        kept, _record = compact(items, max_bytes=10)
        self.assertIn("auth", [entry.item_id for entry in kept])


class TestSummarisationCountsAgainstTheBudget(unittest.TestCase):
    def test_a_summary_replaces_the_history_it_covers(self):
        items = [item(f"h{index}", ItemClass.HISTORY, 3_000) for index in range(4)]
        kept, record = compact(items, max_bytes=500, summarise=lambda text: "short summary")
        self.assertEqual(record.outcome, CompactionOutcome.SUMMARISED)
        ids = [entry.item_id for entry in kept]
        self.assertIn("summary", ids)
        self.assertTrue(record.summary_digest, "a summary must be identified by its digest")

    def test_a_failing_summariser_falls_back_rather_than_losing_the_context(self):
        def broken(_text):
            raise RuntimeError("provider unavailable")

        items = [item(f"h{index}", ItemClass.HISTORY, 3_000) for index in range(4)]
        kept, record = compact(items, max_bytes=1_000, summarise=broken)
        self.assertEqual(record.outcome, CompactionOutcome.FALLBACK_ELIDED)
        self.assertTrue(record.used_fallback)
        self.assertLessEqual(sum(entry.size_bytes for entry in kept), 1_000)

    def test_repeated_compaction_failure_pauses_instead_of_proceeding(self):
        """§6.2: a context that keeps failing to compact must stop, not shrink silently."""
        items = [item("h", ItemClass.HISTORY, 3_000)]
        kept, record = compact(items, max_bytes=10, consecutive_failures=3, max_consecutive_failures=3)
        self.assertEqual(record.outcome, CompactionOutcome.PAUSED)
        self.assertTrue(record.pause_reason)
        self.assertEqual(len(kept), 1, "a paused compaction must not have dropped anything")

    def test_the_deterministic_summariser_is_bounded(self):
        summary = summarise_deterministically("y" * 10_000, max_chars=200)
        self.assertLessEqual(len(summary.encode("utf-8")), 400)
        self.assertIn("NON-AUTHORITATIVE", summary)


class TestCompactionRecordsItsInputRangeAndEpoch(unittest.TestCase):
    def test_the_record_names_every_input_item(self):
        items = [item("a", ItemClass.HISTORY, 3_000), item("b", ItemClass.HISTORY, 3_000)]
        _kept, record = compact(items, max_bytes=100)
        self.assertEqual(sorted(record.input_item_ids), ["a", "b"])

    def test_a_compaction_moves_the_cache_epoch_with_a_reason(self):
        items = [item("a", ItemClass.HISTORY, 3_000)]
        _kept, record = compact(items, max_bytes=100, cache_epoch=7)
        self.assertEqual(record.cache_epoch, 8)
        self.assertTrue(record.epoch_reason, "an epoch that moved must say why")

    def test_an_unnecessary_compaction_does_not_move_the_epoch(self):
        items = [item("a", ItemClass.HISTORY, 10)]
        _kept, record = compact(items, max_bytes=1_000, cache_epoch=7)
        self.assertEqual(record.cache_epoch, 7)

    def test_every_elision_is_named(self):
        items = [item(f"h{index}", ItemClass.HISTORY, 3_000) for index in range(4)]
        _kept, record = compact(items, max_bytes=1_000)
        self.assertTrue(record.elided, "an elision that is not named is indistinguishable from loss")


if __name__ == "__main__":
    unittest.main()

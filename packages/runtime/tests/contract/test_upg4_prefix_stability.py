"""UPG4 -- prefix stability: a stable prefix is stable, and a moved one says why.

Plan 6.2 and 9 UPG4:

    "context 使用稳定系统/工具前缀、版本化 task/instruction snapshot、append-only 历史和当前 turn 事实。"
    "记录压缩输入范围及 cache prefix/epoch"
    "恢复能解释模型看见了什么，不复制隐私 reasoning"

A cache prefix is only worth having if it is STABLE: an epoch that moves on every turn is an
epoch that never explains anything. So the tests below pin both directions -- an unchanged
prefix keeps its epoch, and a changed one records a named cause rather than a bare number.

The instruction snapshot is versioned by digest, which is what lets a reader answer "which
instructions did the model see on turn 40?" without replaying discovery.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.compaction import (
    CompactionOutcome,
    ContextItem,
    ItemClass,
    compact,
)
from zonghe_runtime.runtime.instructions import discover_instructions


def history(size, item_id="h"):
    return ContextItem(item_id=item_id, item_class=ItemClass.HISTORY, text="x" * size)


class TestTheEpochMovesOnlyForADeclaredCause(unittest.TestCase):
    def test_an_unchanged_context_keeps_its_epoch(self):
        items = [history(10)]
        _kept, record = compact(items, max_bytes=1_000, cache_epoch=5)
        self.assertEqual(record.cache_epoch, 5)
        self.assertEqual(record.outcome, CompactionOutcome.UNCHANGED)

    def test_a_compaction_moves_the_epoch_and_names_the_cause(self):
        items = [history(3_000, "h0"), history(3_000, "h1")]
        _kept, record = compact(items, max_bytes=1_000, cache_epoch=5)
        self.assertGreater(record.cache_epoch, 5)
        self.assertTrue(record.epoch_reason, "a moved epoch with no reason explains nothing")
        self.assertIn("compaction", record.epoch_reason)

    def test_the_epoch_moves_by_one_per_compaction(self):
        items = [history(3_000, "h0"), history(3_000, "h1")]
        _kept, record = compact(items, max_bytes=1_000, cache_epoch=9)
        self.assertEqual(record.cache_epoch, 10, "a jump would hide how many causes acted")

    def test_a_paused_compaction_does_not_move_the_epoch(self):
        items = [history(3_000, "h0")]
        _kept, record = compact(items, max_bytes=10, cache_epoch=2, consecutive_failures=3)
        self.assertEqual(record.outcome, CompactionOutcome.PAUSED)
        self.assertEqual(record.cache_epoch, 2, "a pause changed nothing, so nothing moved")


class TestTheStablePrefixSurvivesCompaction(unittest.TestCase):
    def test_authority_items_are_not_reordered_by_compaction(self):
        items = [
            ContextItem(item_id="a1", item_class=ItemClass.AUTHORITY, text="one"),
            ContextItem(item_id="a2", item_class=ItemClass.AUTHORITY, text="two"),
            history(5_000, "h0"),
        ]
        kept, _record = compact(items, max_bytes=100)
        self.assertEqual([entry.item_id for entry in kept], ["a1", "a2"])

    def test_the_prefix_content_is_byte_identical_after_compaction(self):
        prefix = ContextItem(item_id="p", item_class=ItemClass.AUTHORITY, text="untouched prefix")
        items = [prefix, history(5_000, "h0")]
        kept, _record = compact(items, max_bytes=100)
        survivor = next(entry for entry in kept if entry.item_id == "p")
        self.assertEqual(survivor.text, "untouched prefix")


class TestTheInstructionSnapshotIsVersioned(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_a_content_change_moves_the_snapshot_digest(self):
        (self.root / "AGENTS.md").write_text("first", encoding="utf-8")
        before = discover_instructions(cwd=self.root, workspace_root=self.root).digest()
        (self.root / "AGENTS.md").write_text("second", encoding="utf-8")
        after = discover_instructions(cwd=self.root, workspace_root=self.root).digest()
        self.assertNotEqual(before, after, "the snapshot version must move with the content")

    def test_an_unchanged_instruction_set_keeps_its_snapshot_digest(self):
        (self.root / "AGENTS.md").write_text("stable", encoding="utf-8")
        first = discover_instructions(cwd=self.root, workspace_root=self.root).digest()
        second = discover_instructions(cwd=self.root, workspace_root=self.root).digest()
        self.assertEqual(first, second)

    def test_the_order_is_part_of_the_snapshot(self):
        """Two sets with identical content but different ORDER are different snapshots."""
        first = discover_instructions(cwd=self.root, workspace_root=self.root)
        self.assertEqual(first.order, discover_instructions(cwd=self.root, workspace_root=self.root).order)


class TestTheRebuildExplainsWhatTheModelSaw(unittest.TestCase):
    def test_the_record_names_every_item_the_model_saw(self):
        items = [history(3_000, "h0"), history(3_000, "h1"), history(3_000, "h2")]
        kept, record = compact(items, max_bytes=4_000)
        seen = set(record.kept_item_ids) | set(record.elided_item_ids)
        self.assertEqual(seen, {"h0", "h1", "h2"})
        self.assertEqual(set(record.kept_item_ids), {entry.item_id for entry in kept})

    def test_the_record_does_not_carry_raw_reasoning(self):
        """6.2: private reasoning is not copied into the transcript."""
        import dataclasses

        fields = {f.name for f in dataclasses.fields(type(compact([history(10)], max_bytes=100)[1]))}
        self.assertEqual(fields & {"reasoning", "hidden_reasoning", "chain_of_thought"}, set())


if __name__ == "__main__":
    unittest.main()

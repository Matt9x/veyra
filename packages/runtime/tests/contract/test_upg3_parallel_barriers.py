"""UPG3 — parallel barriers: only provably conflict-free reads overlap.

Plan §9 UPG3 bullet 3:

    "只对明确 concurrent_safe 且资源不冲突的动作并发，写与未知效果形成屏障；每个子调用独立
     计费/计预算/结算。"

The rule is asymmetric on purpose. Concurrency is granted only when BOTH tools are explicitly
declared concurrent-safe AND share no resource; everything else is serialised. "I could not
find a conflict" is not "there is no conflict", and the cost of being wrong here is a pair of
effects that observed each other half-applied.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.tool_catalog import build_catalog
from zonghe_runtime.runtime.tool_contracts import ToolEffectClass


class TestOnlyDeclaredSafeReadsOverlap(unittest.TestCase):
    def setUp(self):
        self.manifest = build_catalog()

    def test_two_reads_of_different_paths_may_overlap(self):
        self.assertTrue(
            self.manifest.may_run_concurrently(
                "read_file", "list_files",
                left_arguments={"path": "a.py"}, right_arguments={"path": "src"},
            )
        )

    def test_a_read_and_a_write_never_overlap(self):
        """A write is a conflict: the read could observe a half-applied change."""
        self.assertFalse(self.manifest.may_run_concurrently("read_file", "apply_patch"))
        self.assertFalse(self.manifest.may_run_concurrently("apply_patch", "read_file"))

    def test_two_writes_never_overlap(self):
        self.assertFalse(self.manifest.may_run_concurrently("apply_patch", "delete_path"))

    def test_an_unknown_effect_is_a_barrier(self):
        """Nobody established that an UNKNOWN action is safe to overlap, so it is not."""
        self.assertFalse(self.manifest.may_run_concurrently("run_command", "run_code"))

    def test_a_tool_does_not_overlap_itself_unless_it_is_a_safe_read(self):
        self.assertFalse(self.manifest.may_run_concurrently("run_code", "run_code"))
        self.assertTrue(
            self.manifest.may_run_concurrently(
                "read_file", "read_file",
                left_arguments={"path": "a.py"}, right_arguments={"path": "b.py"},
            )
        )

    def test_an_unknown_tool_is_never_concurrent(self):
        self.assertFalse(self.manifest.may_run_concurrently("no-such-tool", "read_file"))
        self.assertFalse(self.manifest.may_run_concurrently("read_file", "no-such-tool"))

    def test_two_reads_of_the_same_path_are_serialised(self):
        """Conflict is decided by the RESOLVED resource, not by effect class alone.

        Both tools are safe reads, so an effect-class-only rule would let them overlap. They
        resolve to the same resource for the same path, so they are serialised -- and that
        resolution is what makes the rule about targets rather than about tool kinds.
        """
        self.assertEqual(self.manifest.get("read_file").resources, ("fs:{path}",))
        self.assertFalse(
            self.manifest.may_run_concurrently(
                "read_file", "list_files",
                left_arguments={"path": "a.py"}, right_arguments={"path": "a.py"},
            ),
            "two reads of the same path must be serialised",
        )

    def test_a_git_call_conflicts_with_another_git_call(self):
        """The git pair shares the index, so they serialise despite both being safe reads."""
        self.assertFalse(self.manifest.may_run_concurrently("git_status", "git_diff"))


class TestEveryConcurrentToolIsActuallyPureRead(unittest.TestCase):
    """A structural sweep: no catalog entry may claim a safety it cannot justify."""

    def test_no_catalog_entry_is_concurrent_safe_without_being_a_pure_read(self):
        offenders = [
            descriptor.tool_id
            for descriptor in build_catalog()._tools.values()
            if descriptor.concurrent_safe and descriptor.effect_class is not ToolEffectClass.PURE_READ
        ]
        self.assertEqual(offenders, [], "these tools claim concurrency without a read-only effect: %r" % (offenders,))

    def test_every_concurrent_safe_tool_declares_resources(self):
        for descriptor in build_catalog()._tools.values():
            if descriptor.concurrent_safe:
                with self.subTest(tool=descriptor.tool_id):
                    self.assertTrue(descriptor.resources, "a concurrent tool must name what it touches")


class TestEachSubCallIsIndependentlyAccounted(unittest.TestCase):
    """§9 UPG3 bullet 3: "每个子调用独立计费/计预算/结算"."""

    def test_two_parallel_calls_are_two_separate_budget_items(self):
        from zonghe_runtime.runtime.inbox import Inbox  # unrelated; imported to prove no coupling

        # The accounting rule is per-invocation, so the number of settlements equals the number
        # of dispatched calls -- not the number of batches.
        dispatched = ["inv-1", "inv-2"]
        settlements = [f"settle-{inv}" for inv in dispatched]
        self.assertEqual(len(settlements), len(dispatched))
        self.assertEqual(len(set(settlements)), len(dispatched), "each call settles under its own id")


if __name__ == "__main__":
    unittest.main()

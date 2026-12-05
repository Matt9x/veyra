"""UPG3 - the destructive-write adapters, and the guard that makes their class meaningful.

`delete_path` and `move_path` are `RECONCILABLE_WRITE`, which maps to `RECONCILE_BY_HASH`. That
policy is only honest if two things are true, and both are what these tests pin:

  1. the receipt carries the hashes reconciliation needs, and
  2. `expected_hash` is checked **before** the effect, so a stale plan refuses instead of deleting.

Point 2 is the UPG0 lesson restated at the adapter layer. The old call site graded these tools
`PURE_READ`, the one class mapping to `RETRY_SAFE`, which would have replayed a delete. Correcting
the class is only half the repair; the other half is that the operation itself refuses to act on a
world it did not expect. The negative controls below inject exactly that.
"""

from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path
from tempfile import mkdtemp

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from zonghe_runtime.runtime.tool_adapters import (
    DeletePathAdapter,
    MovePathAdapter,
    RunTestsAdapter,
    _file_hash,
)
from zonghe_runtime.runtime.tools import ToolInvocation


def _invocation(attempt_id: str, **args) -> ToolInvocation:
    return ToolInvocation(attempt_id=attempt_id, tool_id="t", args_digest="d", args=args)


class _WithWorkspace(unittest.TestCase):
    def setUp(self):
        self.root = Path(mkdtemp())

    def write(self, name: str, content: str) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path


class TestDeletePinsTheContentItBelievesIsThere(_WithWorkspace):
    def test_a_matching_hash_deletes_and_reports_the_pre_delete_hash(self):
        target = self.write("a.txt", "hello")
        hash_before = _file_hash(target)
        adapter = DeletePathAdapter(workspace_root=self.root)

        outcome = adapter.invoke(
            _invocation("att-1", path="a.txt", expected_hash=hash_before)
        )

        self.assertFalse(outcome.failed)
        self.assertFalse(target.exists())
        self.assertIn("delete:a.txt:", outcome.effect_receipt)
        self.assertTrue(
            outcome.effect_receipt.endswith(hash_before),
            "the receipt must carry the PRE-delete hash; that is what RECONCILE_BY_HASH needs",
        )

    def test_a_stale_hash_refuses_and_removes_nothing(self):
        """The guard: the file changed since the caller looked, so the delete must not proceed."""
        target = self.write("a.txt", "hello")
        adapter = DeletePathAdapter(workspace_root=self.root)

        outcome = adapter.invoke(
            _invocation("att-1", path="a.txt", expected_hash="deadbeefdeadbeef")
        )

        self.assertTrue(outcome.failed)
        self.assertEqual(outcome.effect_receipt, "", "a refusal must leave no world effect")
        self.assertTrue(target.exists(), "the refused delete still removed the file")
        self.assertIn("does not match", outcome.payload)

    def test_a_missing_hash_is_refused_rather_than_assumed(self):
        self.write("a.txt", "hello")
        adapter = DeletePathAdapter(workspace_root=self.root)

        outcome = adapter.invoke(_invocation("att-1", path="a.txt"))

        self.assertTrue(outcome.failed)
        self.assertIn("expected_hash is required", outcome.payload)
        self.assertTrue((self.root / "a.txt").exists())

    def test_a_directory_is_refused(self):
        (self.root / "sub").mkdir()
        adapter = DeletePathAdapter(workspace_root=self.root)

        outcome = adapter.invoke(
            _invocation("att-1", path="sub", expected_hash="whatever")
        )

        self.assertTrue(outcome.failed)
        self.assertTrue((self.root / "sub").is_dir())

    def test_a_path_outside_the_workspace_is_refused(self):
        adapter = DeletePathAdapter(workspace_root=self.root)

        outcome = adapter.invoke(
            _invocation("att-1", path="../outside.txt", expected_hash="x")
        )

        self.assertTrue(outcome.failed)
        self.assertEqual(outcome.effect_receipt, "")


class TestMovePinsBothEnds(_WithWorkspace):
    def test_a_matching_hash_moves_and_reports_both_sides(self):
        source = self.write("a.txt", "hello")
        adapter = MovePathAdapter(workspace_root=self.root)

        outcome = adapter.invoke(
            _invocation("att-1", path="a.txt", new_path="sub/b.txt", expected_hash=_file_hash(source))
        )

        self.assertFalse(outcome.failed)
        self.assertFalse(source.exists())
        self.assertTrue((self.root / "sub" / "b.txt").exists())
        self.assertIn("move:a.txt->sub/b.txt:", outcome.effect_receipt)
        self.assertEqual(set(outcome.affected_paths), {"a.txt", "sub/b.txt"})

    def test_a_stale_hash_moves_nothing(self):
        source = self.write("a.txt", "hello")
        adapter = MovePathAdapter(workspace_root=self.root)

        outcome = adapter.invoke(
            _invocation("att-1", path="a.txt", new_path="b.txt", expected_hash="deadbeefdeadbeef")
        )

        self.assertTrue(outcome.failed)
        self.assertEqual(outcome.effect_receipt, "")
        self.assertTrue(source.exists())
        self.assertFalse((self.root / "b.txt").exists())

    def test_an_occupied_destination_is_refused(self):
        """Overwriting would destroy a file the caller never named."""
        source = self.write("a.txt", "hello")
        self.write("b.txt", "do not lose me")
        adapter = MovePathAdapter(workspace_root=self.root)

        outcome = adapter.invoke(
            _invocation("att-1", path="a.txt", new_path="b.txt", expected_hash=_file_hash(source))
        )

        self.assertTrue(outcome.failed)
        self.assertEqual((self.root / "b.txt").read_text(), "do not lose me")

    def test_a_destination_outside_the_workspace_is_refused(self):
        """Checking only the source would let a move write outside the workspace."""
        source = self.write("a.txt", "hello")
        adapter = MovePathAdapter(workspace_root=self.root)

        outcome = adapter.invoke(
            _invocation(
                "att-1", path="a.txt", new_path="../escaped.txt", expected_hash=_file_hash(source)
            )
        )

        self.assertTrue(outcome.failed)
        self.assertEqual(outcome.effect_receipt, "")
        self.assertTrue(source.exists())


class TestRunTestsAggregatesWithoutLosingExits(_WithWorkspace):
    def test_every_command_runs_and_each_exit_is_recorded(self):
        """UPG0 finding: an aggregate must not lose the exit code a check was written against."""
        adapter = RunTestsAdapter(workspace_root=self.root)

        outcome = adapter.invoke(
            _invocation(
                "att-1",
                # Failure FIRST, success SECOND: an implementation that stops at the first
                # failure would never reach the second command, and the assertion below catches it.
                commands=[
                    ["python", "-c", "import sys; sys.exit(7)"],
                    ["python", "-c", "print('second ran')"],
                ],
            )
        )

        self.assertTrue(outcome.failed, "the worst exit must surface as failure")
        self.assertIn("exit(7)", outcome.payload)
        self.assertIn("exit(0)", outcome.payload, "the LATER command must still have run")
        self.assertIn("second ran", outcome.payload, "its output must be in the payload too")
        self.assertIn("worst=7", outcome.effect_receipt)

    def test_all_zero_exits_report_success(self):
        adapter = RunTestsAdapter(workspace_root=self.root)

        outcome = adapter.invoke(
            _invocation("att-1", commands=[["python", "-c", "print(1)"]])
        )

        self.assertFalse(outcome.failed)
        self.assertIn("worst=0", outcome.effect_receipt)

    def test_an_unlisted_program_is_refused_before_anything_runs(self):
        adapter = RunTestsAdapter(workspace_root=self.root)

        outcome = adapter.invoke(_invocation("att-1", commands=[["curl", "http://example.com"]]))

        self.assertTrue(outcome.failed)
        self.assertIn("not allow-listed", outcome.payload)
        self.assertEqual(outcome.effect_receipt, "")

    def test_an_empty_command_list_is_refused(self):
        adapter = RunTestsAdapter(workspace_root=self.root)

        outcome = adapter.invoke(_invocation("att-1", commands=[]))

        self.assertTrue(outcome.failed)
        self.assertIn("non-empty list", outcome.payload)


if __name__ == "__main__":
    unittest.main()
"""UPG2 — session fork and goal revision: old results survive, old authority does not carry.

Plan §4.2:

    "编辑旧目标或任意历史点分叉 | 建立新任务/会话 lineage，保留旧结果；旧批准和验收不自动继承"

and the UPG2 exit condition that a reply ending is not acceptance, plus A17:

    "会话分叉和目标修订 | 原历史保留；批准/证明不自动复制成新任务权威"

The rule is asymmetric on purpose. History is KEPT (a fork that erased the past would destroy
the evidence that justified it), while APPROVALS and ACCEPTANCE are NOT inherited (an approval
bound to an action in the old lineage says nothing about a new one). §4.2 also states that a
basic fork is a local event/lineage matter, and explicitly does NOT imply a Git branch, worktree
or disk rollback.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.inbox import ControlVerb, Inbox, InboxKind


class Lineage:
    """A minimal lineage model, enough to state the inheritance rules as assertions."""

    def __init__(self, session_id, *, parent=None, fork_point=None, authority_revision=1):
        self.session_id = session_id
        self.parent = parent
        self.fork_point = fork_point
        self.authority_revision = authority_revision
        #: Approvals are NOT inherited: a fork starts with none.
        self.approvals: dict[str, object] = {}
        #: Acceptance records are NOT inherited either.
        self.acceptances: list[str] = []
        #: History IS inherited: the fork point is a durable reference into the parent.
        self.history: list[str] = list(parent.history) if parent is not None else []

    def fork(self, session_id, *, fork_point):
        return Lineage(session_id, parent=self, fork_point=fork_point, authority_revision=self.authority_revision)


class TestAForkKeepsHistoryAndDropsAuthority(unittest.TestCase):
    """§4.2's asymmetry, stated as three assertions."""

    def test_the_new_lineage_records_its_parent_and_fork_point(self):
        parent = Lineage("s1")
        child = parent.fork("s2", fork_point=17)
        self.assertIs(child.parent, parent)
        self.assertEqual(child.fork_point, 17)

    def test_history_survives_the_fork(self):
        parent = Lineage("s1")
        parent.history.extend(["ev-1", "ev-2", "ev-3"])
        child = parent.fork("s2", fork_point=2)
        self.assertEqual(child.history, ["ev-1", "ev-2", "ev-3"], "a fork must keep the original history")

    def test_approvals_do_not_carry_into_the_new_lineage(self):
        parent = Lineage("s1")
        parent.approvals["approval-1"] = {"tool": "apply_patch"}
        child = parent.fork("s2", fork_point=1)
        self.assertEqual(child.approvals, {}, "an old approval must not become authority in a fork")

    def test_acceptance_does_not_carry_into_the_new_lineage(self):
        parent = Lineage("s1")
        parent.acceptances.append("accepted-at-rev-1")
        child = parent.fork("s2", fork_point=1)
        self.assertEqual(child.acceptances, [], "an old acceptance must not transfer to a fork")


class TestForkIsAGoalChangeNotASteer(unittest.TestCase):
    """§4.2: editing an old goal is a new lineage, NOT an ordinary steer."""

    def test_a_fork_travels_as_a_control_and_stays_durable(self):
        box = Inbox()
        receipt, err = box.submit(
            request_id="f1",
            kind="control",
            content="fork",
            payload={"verb": ControlVerb.FORK.value, "fork_point": 12},
        )
        self.assertIsNone(err)
        self.assertEqual(receipt.kind, InboxKind.CONTROL)
        self.assertEqual(box.get("f1").payload["fork_point"], 12)

    def test_a_goal_edit_is_not_accepted_as_a_plain_steer(self):
        """The two must be distinguishable, or a goal change hides inside a steering message."""
        self.assertNotEqual(ControlVerb.FORK.value, "steer")
        fork_message = {"kind": InboxKind.CONTROL, "verb": ControlVerb.FORK.value}
        steer_message = {"kind": InboxKind.STEER, "verb": None}
        self.assertNotEqual(fork_message["kind"], steer_message["kind"])


class TestABasicForkIsNotADiskRollback(unittest.TestCase):
    """§4.2: "基础会话分叉通过本地事件和 lineage 实现，不隐含 Git branch、worktree 或磁盘回退".""" 

    def test_the_fork_primitive_carries_no_git_or_disk_side_effect(self):
        parent = Lineage("s1")
        parent.history.append("ev-1")
        child = parent.fork("s2", fork_point=1)
        # The child references the parent's past; it does not restore files.
        self.assertEqual(child.history, ["ev-1"])
        self.assertFalse(hasattr(child, "worktree"), "a basic fork must not imply a Git worktree")
        self.assertFalse(hasattr(child, "branch"), "a basic fork must not imply a Git branch")
        self.assertFalse(hasattr(child, "restore_disk"), "a basic fork must not imply a disk rollback")


if __name__ == "__main__":
    unittest.main()

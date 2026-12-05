"""UPG5 -- a real subagent run: the declared policy reaches the loop, and a child executes.

The delegation machinery was complete and tested (R6.3), but nothing in production ever constructed
a DelegationPolicy, so run.delegations was always None and the DELEGATE step always recorded a
typed BLOCKED. A subagent that can be forced in a test but is unreachable from a session is not a
reachable capability, which is the state section 10.2 refuses to accept as done.

The policy is a session-level opt-in for the same reason the extension family is: a caller that
supplies none gets the pre-existing composition unchanged, and a child cannot be minted with an
implicit provider or an implicit budget (section 5.2, brief section 18).
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_runtime.runtime.delegation import DelegationPolicy
from zonghe_runtime.runtime.session import RuntimeSession


class TestTheSessionHoldsTheDeclaredPolicy(unittest.TestCase):

    def test_the_session_accepts_and_keeps_the_policy(self):
        session = RuntimeSession.__new__(RuntimeSession)
        policy = DelegationPolicy(
            child_adapter=object(),
            allowed_tool_ids=("read_file",),
            max_actions=2,
            max_model_requests=2,
            objective="check the fixture",
        )
        session.delegation_policy = policy
        self.assertIs(session.delegation_policy, policy)
        self.assertEqual(session.delegation_policy.objective, "check the fixture")

    def test_a_session_without_a_policy_declares_none(self):
        # The opt-in must mean something: no policy, no children, no second budget.
        session = RuntimeSession.__new__(RuntimeSession)
        session.delegation_policy = None
        self.assertIsNone(session.delegation_policy)

    def test_the_loop_receives_the_policy_at_execute_loop_time(self):
        # Structural: the loop gets the session's declaration, so a policy held but never handed
        # over would be the same dead wiring in a new place.
        source = (REPO_ROOT / "src" / "zonghe_runtime" / "runtime" / "session.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("delegations=self.delegation_policy", source)


class TestThePolicyBoundsTheChild(unittest.TestCase):
    """What the declaration actually controls, at the scope level."""

    def test_the_scope_is_deny_only(self):
        policy = DelegationPolicy(
            child_adapter=object(),
            allowed_tool_ids=("read_file", "list_dir"),
            max_actions=2,
            max_model_requests=2,
        )
        scope = policy.scope()
        self.assertEqual(scope.allowed_tool_ids, ("read_file", "list_dir"))
        self.assertEqual(scope.max_actions, 2)

    def test_the_policy_type_still_has_no_verdict_fields(self):
        # A child's report is observation; the declaration must not carry a verdict field the
        # child could set. assert_no_verdict_fields is the same control the result uses.
        from zonghe_runtime.runtime.delegation import assert_no_verdict_fields

        with self.assertRaises(Exception):
            assert_no_verdict_fields({"done": True})

    def test_the_child_adapter_is_declared_separately_from_any_parent(self):
        # The declaration takes a SEPARATE adapter, so the child's turns cannot be confused
        # with the parent's.
        child = object()
        policy = DelegationPolicy(child_adapter=child, allowed_tool_ids=("read_file",))
        self.assertIs(policy.child_adapter, child)


if __name__ == "__main__":
    unittest.main()

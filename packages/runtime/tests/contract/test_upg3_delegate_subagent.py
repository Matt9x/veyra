"""UPG3 - delegate_subagent: the brief cannot name its own authority.

Section 6.3 gives a child a tool subset, a budget slice and a READ-only profile, and says a child
result is observation rather than the parent verification. Core ADR-0048 implements that by
letting the model supply **only the brief**: the provider, the budget and the forced read-only profile
all come from a bridge the runner owns.

The tests here pin the three ways that could be undermined, and each has a negative control:

  1. a brief that smuggles an authority key (profile, parent_budget, capability) is REFUSED;
  2. with no bridge the call is DENIED -- unconfigured, not unsafe, because a runtime must never mint
     a child agent with an implicit provider or an implicit budget; and
  3. the returned fact is reported as MATERIAL, never rendered into a verdict.

The manifest brief was a string when this was written, against Core dict with extra="forbid".
That is a contract mismatch, so the manifest was corrected rather than the adapter accepting a
shape Core would reject.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from tempfile import mkdtemp

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from zonghe_runtime.runtime.tool_adapters import (
    DELEGATION_FORBIDDEN_BRIEF_KEYS,
    DelegateSubagentAdapter,
)
from zonghe_runtime.runtime.tools import ToolInvocation


def _invocation(attempt_id: str, **args) -> ToolInvocation:
    return ToolInvocation(
        attempt_id=attempt_id, tool_id="delegate_subagent", args_digest="d", args=args
    )


class TestABriefCannotNameItsOwnAuthority(unittest.TestCase):
    def setUp(self):
        self.root = Path(mkdtemp())
        self.calls: "list[dict]" = []
        self.adapter = DelegateSubagentAdapter(
            workspace_root=self.root,
            bridge=lambda brief: self.calls.append(brief) or {"delegation_id": "d-1"},
        )

    def test_every_forbidden_key_is_refused(self):
        for key in DELEGATION_FORBIDDEN_BRIEF_KEYS:
            with self.subTest(key=key):
                outcome = self.adapter.invoke(
                    _invocation("d1", brief={"objective": "read it", key: "anything"})
                )
                self.assertTrue(outcome.failed, "%r was accepted in a brief" % key)
                self.assertEqual(outcome.effect_receipt, "", "a refusal must leave no effect")
                self.assertIn(key, outcome.payload)

    def test_a_refused_brief_never_reaches_the_bridge(self):
        """The check must be BEFORE the effect, or a child agent was already minted."""
        self.adapter.invoke(_invocation("d1", brief={"objective": "x", "profile": "full"}))

        self.assertEqual(self.calls, [], "the bridge was called for a rejected brief")

    def test_an_honest_brief_reaches_the_bridge(self):
        self.adapter.invoke(_invocation("d1", brief={"objective": "read the README"}))

        self.assertEqual(self.calls, [{"objective": "read the README"}])


class TestUnconfiguredIsDeniedNotUnsafe(unittest.TestCase):
    def test_a_missing_bridge_is_a_refusal_with_a_reason(self):
        adapter = DelegateSubagentAdapter(workspace_root=Path(mkdtemp()))

        outcome = adapter.invoke(_invocation("d1", brief={"objective": "read it"}))

        self.assertTrue(outcome.failed)
        self.assertEqual(outcome.effect_receipt, "")
        self.assertIn("not configured", outcome.payload)
        self.assertIn("no delegation bridge", outcome.payload)


class TestTheBriefMustBeAnObject(unittest.TestCase):
    def test_a_string_brief_is_refused(self):
        """Core DelegationRequest takes a dict; a string would fail at the far end."""
        adapter = DelegateSubagentAdapter(workspace_root=Path(mkdtemp()), bridge=lambda b: "ok")

        outcome = adapter.invoke(_invocation("d1", brief="just read it"))

        self.assertTrue(outcome.failed)
        self.assertIn("non-empty object", outcome.payload)

    def test_an_empty_brief_is_refused(self):
        adapter = DelegateSubagentAdapter(workspace_root=Path(mkdtemp()), bridge=lambda b: "ok")

        outcome = adapter.invoke(_invocation("d1", brief={}))

        self.assertTrue(outcome.failed)


class TestTheResultIsMaterialNotAVerdict(unittest.TestCase):
    def test_a_dict_fact_is_rendered_as_material(self):
        adapter = DelegateSubagentAdapter(
            workspace_root=Path(mkdtemp()),
            bridge=lambda b: {"delegation_id": "d-42", "status": "RETURNED", "material": "3 files"},
        )

        outcome = adapter.invoke(_invocation("d1", brief={"objective": "count files"}))

        self.assertFalse(outcome.failed)
        self.assertIn("d-42", outcome.effect_receipt)
        self.assertIn("3 files", outcome.payload)

    def test_the_adapter_invents_no_verdict_field(self):
        """The adapter must not add a pass/fail reading the bridge never produced."""
        adapter = DelegateSubagentAdapter(
            workspace_root=Path(mkdtemp()), bridge=lambda b: {"delegation_id": "d-1"}
        )

        outcome = adapter.invoke(_invocation("d1", brief={"objective": "x"}))

        lowered = outcome.payload.lower()
        for verdict in ("passed", "verified", "accepted", "done", "satisfied"):
            with self.subTest(verdict=verdict):
                self.assertNotIn(verdict, lowered)

    def test_an_object_fact_with_as_material_is_used(self):
        class Fact:
            delegation_id = "d-7"

            def as_material(self) -> str:
                return "child found: alpha, beta"

        adapter = DelegateSubagentAdapter(
            workspace_root=Path(mkdtemp()), bridge=lambda b: Fact()
        )

        outcome = adapter.invoke(_invocation("d1", brief={"objective": "x"}))

        self.assertIn("alpha, beta", outcome.payload)
        self.assertIn("d-7", outcome.effect_receipt)

    def test_a_bridge_that_raises_becomes_a_refusal_not_a_crash(self):
        def explode(_brief):
            raise RuntimeError("child provider is unavailable")

        adapter = DelegateSubagentAdapter(workspace_root=Path(mkdtemp()), bridge=explode)

        outcome = adapter.invoke(_invocation("d1", brief={"objective": "x"}))

        self.assertTrue(outcome.failed)
        self.assertIn("child provider is unavailable", outcome.payload)
        self.assertEqual(outcome.effect_receipt, "")


if __name__ == "__main__":
    unittest.main()

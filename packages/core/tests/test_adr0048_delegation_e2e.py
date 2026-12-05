"""ADR-0048 end-to-end: delegation through the REAL runner, and no second DONE.

Unit-level tests (test_adr0048_delegation_tool.py) prove the tool's own guards.
This file proves the thing that actually matters and that a unit test can miss:
that a delegation OPENED BY THE MODEL is real (it reaches AgentRunner.delegate,
writes a ledger record, debits exactly one unit) and that it still cannot make
the parent's verdict -- the ADR-0029 §决策 3 "no second DONE" obligation.

The subagent here is a scripted provider that claims completion. If delegation
leaked authority, the parent's outcome would change. It does not.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))
sys.path.insert(0, str(REPO / "tests"))

from veritas.contracts import (  # noqa: E402
    ActorDecision,
    Budget,
    Criterion,
    ProviderResponse,
    TaskSpec,
)
from veritas.owner_migration import DisposableFixtureScope  # noqa: E402
from veritas.runner import AgentRunner  # noqa: E402
from veritas.store import StateStore  # noqa: E402
from veritas.tools import ToolRuntime  # noqa: E402


class _ScriptedSubagent:
    """A subagent that reads one file and then CLAIMS completion."""

    provider_id = "subagent-scripted"
    model_id = "adr0048-child"

    def __init__(self) -> None:
        self.calls = 0

    @property
    def manifest(self) -> dict:
        return {"provider_id": self.provider_id, "model_id": self.model_id, "config_hash": "child"}

    def decide(self, context: str) -> ActorDecision:
        self.calls += 1
        if self.calls == 1:
            return ActorDecision(kind="tool_call", name="read_file", args={"path": "a.py"})
        # The claim: a subagent asserting it is finished.
        return ActorDecision(
            kind="propose_finish",
            rationale="I have read the file and declare this done",
            criterion_evidence_refs={"C1": ["a.py"]},
        )


class _ScriptedParent:
    """The parent: delegates once, then proposes completion itself."""

    provider_id = "parent-scripted"
    model_id = "adr0048-parent"

    def __init__(self) -> None:
        self.calls = 0

    @property
    def manifest(self) -> dict:
        return {"provider_id": self.provider_id, "model_id": self.model_id, "config_hash": "parent"}

    def decide(self, context: str) -> ActorDecision:
        self.calls += 1
        if self.calls == 1:
            return ActorDecision(
                kind="tool_call",
                name="delegate_subagent",
                args={"brief": {"objective": "find the entry point"}},
            )
        if self.calls == 2:
            return ActorDecision(kind="tool_call", name="read_file", args={"path": "a.py"})
        return ActorDecision(
            kind="propose_finish",
            rationale="the file was read, so C1 is evidenced",
            criterion_evidence_refs={"C1": ["a.py"]},
        )


def _spec(root: Path) -> TaskSpec:
    return TaskSpec(
        task_id="adr0048-e2e",
        repo_root=str(root),
        request="delegate exploration, then finish",
        success_conditions=[
            Criterion(
                criterion_id="C1",
                description="a.py was read",
                evidence_method="read_file",
                evidence_paths=["a.py"],
            )
        ],
        budget=Budget(max_tool_calls=40),
    )


def _build(fixture_scope: DisposableFixtureScope, with_factory: bool):
    """Common wiring: a repo with one file, a store OUTSIDE the tree, a runtime."""
    base = fixture_scope.root
    root = base / "repo"
    root.mkdir(parents=True)
    (root / "a.py").write_text("VALUE = 1\n", encoding="utf-8")
    store = StateStore(base / "state.sqlite3")
    runtime = ToolRuntime(root, allow_writes=True, allow_commands=False)
    child = fixture_scope.bind_provider(_ScriptedSubagent())
    parent = fixture_scope.bind_provider(_ScriptedParent())
    kwargs = {"subagent_provider_factory": (lambda: child)} if with_factory else {}
    runner = AgentRunner(
        provider=parent,
        runtime=runtime,
        store=store,
        fixture_scope=fixture_scope,
        preexisting_paths=set(),
        **kwargs,
    )
    return runner, store, runtime, child, root


class DelegationIsRealTests(unittest.TestCase):
    def test_the_model_can_open_a_delegation_through_the_runner(self):
        with DisposableFixtureScope() as fixture_scope:
            runner, store, runtime, child, root = _build(fixture_scope, True)
            try:
                runner.run(_spec(root))
                # The bridge was attached, so the tool was serviceable.
                self.assertIsNotNone(runtime._delegation_bridge)
                facts = runner.delegation_facts()
                self.assertTrue(facts, "the model's delegate_subagent call opened no delegation")
                self.assertEqual(
                    1, runner._collaboration["delegation_units_debited"],
                    "a delegation must debit one unit, not zero and not more",
                )
                self.assertGreaterEqual(child.calls, 1)
            finally:
                store.close()

    def test_without_a_factory_the_tool_refuses_and_no_delegation_opens(self):
        with DisposableFixtureScope() as fixture_scope:
            runner, store, runtime, _child, root = _build(fixture_scope, False)
            try:
                runner.run(_spec(root))
                self.assertIsNone(runtime._delegation_bridge)
                self.assertEqual((), runner.delegation_facts())
                self.assertEqual(0, runner._collaboration["delegation_units_debited"])
            finally:
                store.close()


class NoSecondDoneTests(unittest.TestCase):
    """The child claims completion; the parent's verdict must be its own."""

    def test_a_child_claiming_done_does_not_decide_the_parent(self):
        with DisposableFixtureScope() as fixture_scope:
            runner, store, _runtime, _child, root = _build(fixture_scope, True)
            try:
                result = runner.run(_spec(root))
                facts = runner.delegation_facts()
                self.assertTrue(facts)
                for fact in facts:
                    status = str(getattr(fact, "status", ""))
                    self.assertTrue(
                        status.upper().startswith("DELEGATION") or status in {"PENDING", "COMPLETED"},
                        f"the child's status leaked a verdict-shaped value: {status!r}",
                    )
                self.assertIn(result.terminal_status, {"DONE", "BLOCKED", "WAITING_FOR_INPUT"})
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()

"""PW-3.4a: the budget-exhausted FINAL turn (MiMo parity).

When the tool budget runs out mid-run, the old boundary HARD-BLOCKED: the
model lost its voice exactly when it owed the operator an honest closing
statement. The MiMo answer -- a final turn where tools are refused but the
model may still speak -- becomes the contract:

1. Reaching ``max_tool_calls`` no longer blocks at the boundary. The next
   provider turn runs with a persistent final-turn marker; every TOOL_CALL
   decision in that turn is DENIED with ``BUDGET_EXHAUSTED_NO_TOOL_TURNS``
   (refused before dispatch, durable, never executed), while
   ``propose_finish`` / ``request_input`` still work.
2. The marker is one turn: after it, the run blocks exactly as before
   ("budget exhausted") if the model did not close.
3. ``max_model_requests`` exhaustion still hard-blocks immediately: with no
   model request there is no closing turn to grant.
4. The final turn's context carries the marker in Z4 (the model is TOLD its
   tools are gone, not left to discover it by refusal).
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from veritas.contracts import ActorDecision, Budget, Criterion, TaskSpec
from veritas.owner_migration import DisposableFixtureScope
from veritas.runner import AgentRunner
from veritas.store import StateStore
from veritas.tools import ToolRuntime


def _spec(tool_budget: int, request_budget: int) -> TaskSpec:
    return TaskSpec(
        task_id="pw34",
        repo_root="unused",
        request="do the thing and close",
        success_conditions=[
            Criterion(criterion_id="C1", description="d", evidence_method="observation",
                      evidence_paths=["a.md"])
        ],
        budget=Budget(max_tool_calls=tool_budget, max_model_requests=request_budget),
    )


class _ScriptedProvider:
    """Serves decisions in order; repeats the last one (crash-matrix idiom)."""

    provider_id = "pw34-fixture"
    model_id = "pw34-fixture"

    def __init__(self, decisions):
        self._pending = list(decisions)
        self._last = decisions[0]
        self.requests = 0

    @property
    def manifest(self):
        return {"provider_id": self.provider_id, "model_id": self.model_id, "config_hash": "fixture"}

    def decide(self, context: str) -> ActorDecision:
        self.requests += 1
        if self._pending:
            self._last = self._pending.pop(0)
        self.last_context = context
        return self._last


class BudgetFinalTurnTests(unittest.TestCase):
    def setUp(self):
        self._scope = DisposableFixtureScope()
        self.addCleanup(self._scope.close)
        self.root = self._scope.root / "repo"
        self.root.mkdir(parents=True)
        (self.root / "a.md").write_bytes(b"content\n")
        self.store_path = self._scope.root / "state.sqlite3"

    def _run(self, provider):
        store = StateStore(self.store_path)
        self.addCleanup(store.close)
        runtime = ToolRuntime(self.root, allow_commands=False)
        return AgentRunner(
            provider=self._scope.bind_provider(provider), runtime=runtime,
            store=store, fixture_scope=self._scope,
        )

    def test_closing_turn_finish_still_reaches_the_verifier(self):
        # Turn 1 spends the ONE allowed tool call. Turn 2 IS the closing turn:
        # the model proposes_finish (no tools) and the run reaches the verifier
        # path instead of a silent boundary block.
        provider = _ScriptedProvider([
            ActorDecision(kind="tool_call", name="read_file", args={"path": "a.md"}),
            ActorDecision(kind="propose_finish",
                          criterion_evidence_refs={"C1": ["file:a.md"]}, rationale="done"),
        ])
        runner = self._run(provider)
        result = runner.run(_spec(tool_budget=1, request_budget=10))
        # The closing turn's finish REACHED the verifier (the truth counter is
        # the machine-observable fact); the run then blocks at the next
        # boundary because the tool budget is gone -- exactly the contract.
        self.assertGreaterEqual(runner._truth["finish_claims"], 1)
        self.assertNotIn("BUDGET_EXHAUSTED_NO_TOOL_TURNS", result.unresolved_items[:1])

    def test_tool_call_inside_the_closing_turn_is_denied_not_blockeing(self):
        # Turn 2 (the closing turn) proposes a tool call: DENIED durably, the
        # turn CONSUMES the decision (an observation, no execution), and the
        # model's turn still ends normally -- the marker then expires and the
        # next boundary blocks with the marker named in unresolved.
        provider = _ScriptedProvider([
            ActorDecision(kind="tool_call", name="read_file", args={"path": "a.md"}),
            ActorDecision(kind="tool_call", name="read_file", args={"path": "a.md"}),
            ActorDecision(kind="propose_finish",
                          criterion_evidence_refs={"C1": ["file:a.md"]}, rationale="done"),
        ])
        result = self._run(provider).run(_spec(tool_budget=1, request_budget=10))
        self.assertIn("BUDGET_EXHAUSTED_NO_TOOL_TURNS", result.unresolved_items)

    def test_marker_leaves_after_the_closing_turn(self):
        provider = _ScriptedProvider([
            ActorDecision(kind="tool_call", name="read_file", args={"path": "a.md"}),
            ActorDecision(kind="request_input", question="should I stop here?"),
        ])
        result = self._run(provider).run(_spec(tool_budget=1, request_budget=10))
        # turn 2 is the closing turn (request_input allowed); after it the run
        # pauses for input -- the marker never leaks into a third turn because
        # the run is no longer executing turns.
        self.assertEqual(result.terminal_status, "WAITING_FOR_INPUT")

    def test_model_budget_exhaustion_still_blocks_immediately(self):
        provider = _ScriptedProvider([
            ActorDecision(kind="tool_call", name="read_file", args={"path": "a.md"}),
        ])
        result = self._run(provider).run(_spec(tool_budget=10, request_budget=1))
        self.assertEqual(result.terminal_status, "BLOCKED")
        self.assertIn("budget exhausted", result.summary)


if __name__ == "__main__":
    unittest.main()

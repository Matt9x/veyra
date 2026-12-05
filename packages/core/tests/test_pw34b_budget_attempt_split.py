"""PW-3.4b: execution budget and security audit are TWO counters.

Owner ruling (2026-11-02): an invocation that never started must not consume
execution budget; a REFUSED invocation must still be recorded and may count
toward attempt/rate-limit metrics. The old runner charged every denial into
``state.tool_calls`` -- the one counter ``max_tool_calls`` consumes -- so a
model that kept asking for a gated read burned its real execution budget
without ever running anything.

Contract:

1. ``state.tool_calls`` (the execution budget) advances ONLY when an
   invocation actually starts (the existing ``launched`` branch). A DENIED
   invocation -- G7 read-only gate, recovery-pending, doom-loop ask, or the
   PW-3.4a closing-turn refusal -- does NOT consume execution budget.
2. Every DENIED invocation still lands durably as an observation and still
   increments the audit counters: ``truth["tool_attempts"]`` (new, every
   attempt including denials) and the existing ``discipline_denials`` /
   ``authorizations_denied`` split. Rate-limit and breaker logic keep reading
   those, never the execution budget.
3. The G7 denial breaker still fires on repeated identical denials: it is
   driven by the failure ledger, not by tool_calls, so freeing the execution
   counter cannot weaken it.
4. ``metrics["tool_calls"]`` keeps reporting the execution count (what was
   actually started); the attempts audit is reported separately.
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


def _spec(tool_budget: int = 3) -> TaskSpec:
    return TaskSpec(
        task_id="pw34b",
        repo_root="unused",
        request="keep asking for a gated read",
        success_conditions=[
            Criterion(criterion_id="C1", description="d", evidence_method="observation",
                      evidence_paths=["a.md"])
        ],
        budget=Budget(max_tool_calls=tool_budget, max_model_requests=20),
    )


class _ScriptedProvider:
    provider_id = "pw34b-fixture"
    model_id = "pw34b-fixture"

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
        return self._last


class ExecutionBudgetVsAuditTests(unittest.TestCase):
    def setUp(self):
        self._scope = DisposableFixtureScope()
        self.addCleanup(self._scope.close)
        self.root = self._scope.root / "repo"
        self.root.mkdir(parents=True)
        (self.root / "a.md").write_bytes(b"content\n")

    def _run(self, provider, runtime=None):
        store = StateStore(self._scope.root / "state.sqlite3")
        self.addCleanup(store.close)
        runtime = runtime or ToolRuntime(self.root, allow_commands=False)
        return AgentRunner(
            provider=self._scope.bind_provider(provider), runtime=runtime,
            store=store, fixture_scope=self._scope,
        )

    def test_denials_do_not_consume_execution_budget(self):
        # REAL refusal path: run_command with commands disabled is refused by
        # authorize() itself, so the settlement is settled and nothing starts.
        # (A monkeypatched call() would not exercise this: the runner builds the
        # settlement before calling, and a settled settlement is the only
        # honest "never started" signal.)
        provider = _ScriptedProvider([
            ActorDecision(kind="tool_call", name="run_command", args={"argv": ["python", "-c", "1"]}),
            ActorDecision(kind="tool_call", name="run_command", args={"argv": ["python", "-c", "1"]}),
            ActorDecision(kind="tool_call", name="run_command", args={"argv": ["python", "-c", "1"]}),
            ActorDecision(kind="request_input", question="stop?"),
        ])
        runner = self._run(provider)
        result = runner.run(_spec(tool_budget=1))
        # Three denials with an execution budget of ONE: the budget is NOT
        # consumed by refusals (tool_calls stays 0), and the run ends on the
        # SECURITY path (the PC-05 failure ledger breaker on repeated
        # identical denials) -- never on "budget exhausted", which is what the
        # old shared counter produced after the first refusal.
        self.assertEqual(result.metrics["tool_calls"], 0, "nothing ever started")
        self.assertNotEqual(result.summary, "budget exhausted")
        self.assertIn("repeated failure without new evidence", result.summary)
        self.assertIn("run_command:POLICY_DENIED", result.unresolved_items[0])
        # ... while the audit still saw every attempt.
        self.assertGreaterEqual(runner._truth.get("tool_attempts", 0), 2)
        self.assertGreaterEqual(runner._truth.get("authorizations_denied", 0), 1)

    def test_started_calls_still_consume_the_execution_budget(self):
        provider = _ScriptedProvider([
            ActorDecision(kind="tool_call", name="read_file", args={"path": "a.md"}),
            ActorDecision(kind="tool_call", name="read_file", args={"path": "a.md"}),
            ActorDecision(kind="request_input", question="stop?"),
        ])
        result = self._run(provider).run(_spec(tool_budget=1))
        # one real read consumed the one allowed call; the second is refused
        # by the PW-3.4a closing turn (denied, not executed, not blocking)
        self.assertEqual(result.metrics["tool_calls"], 1)
        self.assertIn("BUDGET_EXHAUSTED_NO_TOOL_TURNS", result.unresolved_items)


if __name__ == "__main__":
    unittest.main()

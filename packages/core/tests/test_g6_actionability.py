"""G6 regression locks: persistent intent + uncapped actionability in Z4.

Evidence base (G-VERDICT, runtime/beta/ledger.jsonl): the agnes read-only spin
ran to 75 read-only tools while the G2 ACTION CHECKPOINT history notes were
capped at 6, and the task intent lived only in the cached Z1 prefix. These locks
pin the fix: Z4 restates the task intent every turn, and the actionability
block is re-rendered from machine facts on every turn past the threshold --
it can never be exhausted. Z0/Z1 bytes must be untouched (cache invariant).
"""

import json
import unittest

from veritas.context import ContextBuilder
from veritas.context_compiler import ContextCompiler
from veritas.contracts import ActorDecision, Criterion, Observation, ObservationStatus, ProviderResponse, TaskSpec
from veritas.owner_migration import DisposableFixtureScope
from veritas.runner import AgentRunner
from veritas.state import RunState
from veritas.store import StateStore
from veritas.tools import ToolRuntime


def make_spec() -> TaskSpec:
    return TaskSpec(
        task_id="task-g6",
        repo_root=".",
        request="fix the bug in src/app.py and prove it with unittest",
        allowed_paths=["src"],
        must_not_modify=["tests"],
        success_conditions=[Criterion(criterion_id="C1", description="fixed", evidence_method="run_tests")],
    )


def observation(index: int) -> Observation:
    return Observation(
        invocation_id=f"inv-{index}",
        tool="read_file",
        status=ObservationStatus.SUCCEEDED,
        evidence_refs=[f"file:a{index}.md#hash"],
    )


def zone_payload(context: str, zone: str) -> dict:
    for line in context.splitlines():
        if line.startswith(f"⟦{zone}:"):
            return json.loads(line.split(" ", 1)[1])
    raise AssertionError(f"zone {zone} missing")


class G6TaskIntentTests(unittest.TestCase):
    def test_z4_restates_task_intent_every_turn(self):
        compiled = ContextCompiler().compile(make_spec(), RunState(run_id="r", task_id="task-g6"), [observation(1)])
        z4 = zone_payload(compiled.text, "Z4")
        self.assertEqual(z4["task_intent"], "fix the bug in src/app.py and prove it with unittest")

    def test_task_intent_is_single_line_and_bounded(self):
        spec = TaskSpec(
            task_id="task-g6",
            repo_root=".",
            request="line one\nline two\n" + "x" * 400,
            success_conditions=[Criterion(criterion_id="C1", description="d", evidence_method="read_file")],
        )
        compiled = ContextCompiler().compile(spec, RunState(run_id="r", task_id="task-g6"), [])
        z4 = zone_payload(compiled.text, "Z4")
        self.assertNotIn("\n", z4["task_intent"])
        self.assertLessEqual(len(z4["task_intent"]), 200)


class G6ActionabilityTests(unittest.TestCase):
    def compile_with_streak(self, streak: int, progress: int):
        spec = make_spec()
        state = RunState(run_id="r", task_id="task-g6")
        compiler = ContextCompiler()
        first = compiler.compile(spec, state, [], actionability={"read_only_streak": 0, "tools_since_last_progress": 0})
        compiler.commit(first)
        return compiler.compile(
            spec, state, [],
            actionability={"read_only_streak": streak, "tools_since_last_progress": progress},
        )

    def test_below_threshold_no_actionability_block(self):
        compiled = self.compile_with_streak(2, 2)
        self.assertNotIn("actionability", zone_payload(compiled.text, "Z4"))

    def test_threshold_and_beta_spin_render_the_block(self):
        for streak in (3, 75):
            compiled = self.compile_with_streak(streak, 0)
            block = zone_payload(compiled.text, "Z4")["actionability"]
            self.assertEqual(block["read_only_streak"], streak)
            self.assertIn("Do not continue broad exploration", block["directive"])

    def test_no_progress_streak_also_triggers(self):
        compiled = self.compile_with_streak(0, 8)
        self.assertIn("actionability", zone_payload(compiled.text, "Z4"))

    def test_actionability_never_invalidates_the_prefix(self):
        # The whole point of living in Z4: repeating the nudge forever must not
        # cost a single prefix-cache invalidation.
        compiled = self.compile_with_streak(75, 20)
        self.assertEqual(compiled.cache_epoch, 1)
        self.assertEqual(compiled.epoch_reasons, [])


class G6RunnerIntegrationTests(unittest.TestCase):
    def test_provider_contexts_carry_intent_and_uncapped_nudge(self):
        contexts: list[str] = []

        class _SpinningProvider:
            provider_id = "fixture"
            model_id = "g6-spin"

            @property
            def manifest(self):
                return {"provider_id": self.provider_id, "model_id": self.model_id, "config_hash": "fixture"}

            def decide_response(self, context):
                contexts.append(context)
                if len(contexts) <= 4:
                    return ProviderResponse(decision=ActorDecision(kind="tool_call", name="read_file", args={"path": "README.md"}))
                return ProviderResponse(decision=ActorDecision(kind="propose_finish", criterion_evidence_refs={"C1": ["file:README.md"]}, rationale="read evidence"))

        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            (root / "README.md").write_text("fixture\n", encoding="utf-8")
            spec = TaskSpec(
                task_id="g6-spin",
                repo_root=str(root),
                request="stop spinning and act",
                success_conditions=[Criterion(criterion_id="C1", description="read", evidence_method="read_file")],
            )
            store = StateStore(root / "state.sqlite3")
            provider = _SpinningProvider()
            try:
                runner = AgentRunner(
                    provider=fixture_scope.bind_provider(provider),
                    runtime=ToolRuntime(root),
                    store=store,
                    fixture_scope=fixture_scope,
                )
                # UPG9.2 relaxation: this test spins IDENTICAL reads on purpose
                # (the G6 streak is the subject); the doom-loop gate would stop
                # the spin first. Its own behaviour lives in
                # tests/test_upg9_doom_loop.py.
                runner._doom_loop_threshold = 1_000_000
                result = runner.run(spec)
            finally:
                store.close()
            self.assertEqual(result.terminal_status, "DONE")
        early = zone_payload(contexts[0], "Z4")
        self.assertEqual(early["task_intent"], "stop spinning and act")
        self.assertNotIn("actionability", early)
        # contexts[N] is built before the (N+1)-th tool runs, so the block must
        # appear from the 4th provider call (streak 3) onward and stay present on
        # consecutive late turns (the G2 cap would have gone silent here)
        late_blocks = [zone_payload(c, "Z4").get("actionability") for c in contexts[3:5]]
        for block in late_blocks:
            self.assertIsNotNone(block)
            self.assertGreaterEqual(block["tools_since_last_progress"], 3)


if __name__ == "__main__":
    unittest.main()

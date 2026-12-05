"""G7 execution-discipline regression locks.

Evidence base (G6 REAL-MODEL VERDICT, runtime/beta/g6-metrics/): a flash model
ignored the passive Z4 actionability block on 98% of turns (145/148) while
re-reading the same four files 132 times, and F-phase failure mode #1 was
propose_finish idling against a rejecting verifier. These locks pin the
mechanical responses:

- the read-only action gate denies undeclared exploration past a hard streak
  threshold but always admits a BLOCKING_UNKNOWN-declared read, an edit, a
  test, REQUEST_INPUT or a block;
- a completion claim with no new evidence since the previous rejection is
  refused without re-running the verifier, and the third consecutive claim
  blocks the run - DONE semantics untouched (a grounded claim still reaches
  the verifier).
"""

import tempfile
import unittest
from pathlib import Path

from veritas.contracts import ActorDecision, Criterion, IntentAssertion, ObservationStatus, ProviderResponse, TaskSpec
from veritas.owner_migration import DisposableFixtureScope
from veritas.runner import AgentRunner
from veritas.state import RunState
from veritas.store import StateStore
from veritas.tools import ToolRuntime


def acted_anchor() -> IntentAssertion:
    """The artifact the agent was asked to produce, stated as a content fact.

    Any mutating run needs a semantic anchor since the P0 generic false-done
    closure; this one reads the created module and asserts the symbol it defines.
    """
    return IntentAssertion(
        assertion_id="a-acted-symbol",
        criterion_ids=["C1"],
        kind="required_symbol",
        params={"path": "acted.py", "symbol": "acted", "symbol_kind": "function"},
    )


def make_spec(root: str, evidence_method: str = "read_file", assertions=()) -> TaskSpec:
    return TaskSpec(
        task_id="task-g7",
        repo_root=root,
        request="prove you can act on the repo",
        success_conditions=[Criterion(criterion_id="C1", description="acted", evidence_method=evidence_method)],
        intent_assertions=list(assertions),
    )


class ScriptedActor:
    """Decision schedule player; each entry is an ActorDecision."""

    provider_id = "fixture"
    model_id = "g7-scripted"

    def __init__(self, decisions):
        self.decisions = list(decisions)
        self.calls = 0

    @property
    def manifest(self):
        return {"provider_id": self.provider_id, "model_id": self.model_id, "config_hash": "fixture"}

    def decide_response(self, context):
        decision = self.decisions[min(self.calls, len(self.decisions) - 1)]
        self.calls += 1
        return ProviderResponse(decision=decision)


def read(path: str = "README.md", rationale: str | None = None) -> ActorDecision:
    return ActorDecision(kind="tool_call", name="read_file", args={"path": path}, rationale=rationale)


def edit(root: Path) -> ActorDecision:
    """The smallest justified action: create a module the spec's anchor asserts.

    The created artifact is Python and defines a symbol, so the fixture can carry
    a genuine content anchor rather than a decorative one.
    """
    return ActorDecision(
        kind="tool_call",
        name="apply_patch",
        args={"changes": [{"op": "create", "path": "acted.py", "content": "def acted():\n    return True\n"}]},
    )


def finish(ref: str = "file:README.md") -> ActorDecision:
    return ActorDecision(kind="propose_finish", criterion_evidence_refs={"C1": [ref]}, rationale="done")


class RunnerHarness:
    def run(self, tmp: str, decisions, evidence_method: str = "read_file", assertions=()):
        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            (root / "README.md").write_text("fixture\n", encoding="utf-8")
            store = StateStore(root / "state.sqlite3")
            provider = ScriptedActor(decisions)
            try:
                runner = AgentRunner(
                    provider=fixture_scope.bind_provider(provider),
                    runtime=ToolRuntime(root),
                    store=store,
                    fixture_scope=fixture_scope,
                )
                # UPG9.2 relaxation: these scripts repeat IDENTICAL reads on
                # purpose -- that is how the G7 read-only gate (threshold 10)
                # is reached. The doom-loop gate (threshold 3) would stop the
                # script first; its own behaviour lives in
                # tests/test_upg9_doom_loop.py.
                runner._doom_loop_threshold = 1_000_000
                return runner.run(make_spec(str(root), evidence_method, assertions))
            finally:
                store.close()


def scoped_runner(fixture_scope, provider, runtime, store):
    runner = AgentRunner(
        provider=fixture_scope.bind_provider(provider),
        runtime=runtime,
        store=store,
        fixture_scope=fixture_scope,
    )
    # UPG9.2 relaxation: see RunnerHarness.run -- the G7 scripts repeat
    # identical reads by construction.
    runner._doom_loop_threshold = 1_000_000
    return runner


class ReadOnlyGateTests(unittest.TestCase):
    def test_gate_denies_undeclared_read_past_threshold(self):
        decisions = [read() for _ in range(11)] + [finish()]
        with tempfile.TemporaryDirectory() as tmp:
            result = RunnerHarness().run(tmp, decisions)
        self.assertEqual(result.terminal_status, "DONE")
        actionability = result.metrics["actionability"]
        self.assertEqual(actionability["gated_reads_denied"], 1)
        self.assertEqual(actionability["read_only_streak_max"], 10)
        # the 11th read never executed: exactly 10 successful reads then the gate
        # is visible through the streak ceiling alone

    def test_gate_admits_declared_unknown_and_records_it(self):
        declared = "BLOCKING_UNKNOWN: which module owns the parser for field X"
        decisions = [read() for _ in range(10)] + [read(rationale=declared)] + [finish()]
        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            (root / "README.md").write_text("fixture\n", encoding="utf-8")
            store = StateStore(root / "state.sqlite3")
            try:
                runner = scoped_runner(fixture_scope, ScriptedActor(decisions), ToolRuntime(root), store)
                result = runner.run(make_spec(str(root)))
                state_events = [event for event in store.events(run_id=result.run_id) if event["event_type"] == "STATE"]
            finally:
                store.close()
        self.assertEqual(result.terminal_status, "DONE")
        self.assertEqual(result.metrics["actionability"]["gated_reads_denied"], 0)
        known_risks = state_events[-1]["payload"].get("known_risks", [])
        self.assertTrue(any(note.startswith("BLOCKING_UNKNOWN:") for note in known_risks))

    def test_action_resets_the_gate(self):
        # The finishing reference must be a file this spec's declared method
        # (read_file) can actually evidence. Citing notes.md -- a file only ever
        # written -- is a method mismatch, which the P0 semantic-completion
        # repair now refuses on the Intent Gate. README.md is read after the edit,
        # so the arc under test (a denied read, then progress, then a clean read)
        # is unchanged.
        decisions = [read() for _ in range(11)] + [edit(Path(".")), read(), finish(ref="file:README.md")]
        with tempfile.TemporaryDirectory() as tmp:
            result = RunnerHarness().run(tmp, decisions, assertions=[acted_anchor()])
        self.assertEqual(result.terminal_status, "DONE")
        actionability = result.metrics["actionability"]
        self.assertEqual(actionability["gated_reads_denied"], 1)
        self.assertEqual(actionability["last_progress_kind"], "edit")
        # after the edit the streak is 0, so the trailing read executes cleanly
        self.assertLess(actionability["read_only_streak_max"], 12)

    def test_gate_denial_observation_is_honest(self):
        decisions = [read() for _ in range(11)] + [finish()]
        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            (root / "README.md").write_text("fixture\n", encoding="utf-8")
            store = StateStore(root / "state.sqlite3")
            try:
                runner = scoped_runner(fixture_scope, ScriptedActor(decisions), ToolRuntime(root), store)
                result = runner.run(make_spec(str(root)))
                events = store.events(run_id=result.run_id)
            finally:
                store.close()
        self.assertEqual(result.terminal_status, "DONE")
        denied = [
            event["payload"]
            for event in events
            if event["event_type"] == "OBSERVATION" and event["payload"].get("status") == "DENIED"
        ]
        self.assertEqual(len(denied), 1)
        self.assertEqual(denied[0].get("error_class"), "ACTIONABILITY_GATE")
        self.assertIn("READ_ONLY_GATE", (denied[0].get("data") or {}).get("message", ""))


class UngroundedFinishTests(unittest.TestCase):
    def test_repeated_ungrounded_finish_is_refused_and_bounded(self):
        # C1 demands read evidence for a file that was never read, so the first
        # finish is rejected; every later claim has no new evidence either.
        decisions = [read(), finish("file:MISSING.md"), finish("file:MISSING.md"), finish("file:MISSING.md")]
        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            store = StateStore(root / "state.sqlite3")
            try:
                runner = scoped_runner(fixture_scope, ScriptedActor(decisions), ToolRuntime(root), store)
                result = runner.run(make_spec(str(root)))
                verifications = sum(1 for event in store.events(run_id=result.run_id) if event["event_type"] == "VERIFICATION")
            finally:
                store.close()
        self.assertEqual(result.terminal_status, "BLOCKED")
        self.assertEqual(result.summary, "repeated ungrounded finish without new evidence")
        # the verifier ran exactly once: repeats were refused without re-running it
        self.assertEqual(verifications, 1)
        self.assertGreaterEqual(result.metrics["actionability"]["repeated_finish_count"], 2)

    def test_grounded_finish_reaches_the_verifier_again(self):
        # The edit supplies the new evidence that grounds the second claim, so the
        # criterion's declared evidence method is the one that actually produced
        # it. (README.md is never created in this fixture, so a `read_file`
        # declaration could never be satisfied here.)
        decisions = [
            read(),
            finish("file:MISSING.md"),  # rejected (missing evidence)
            edit(Path(".")),            # new evidence -> grounded
            finish("file:acted.py"),    # must reach the verifier again
        ]
        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            store = StateStore(root / "state.sqlite3")
            try:
                runner = scoped_runner(fixture_scope, ScriptedActor(decisions), ToolRuntime(root), store)
                result = runner.run(make_spec(str(root), "apply_patch", [acted_anchor()]))
                verifications = sum(1 for event in store.events(run_id=result.run_id) if event["event_type"] == "VERIFICATION")
            finally:
                store.close()
        self.assertEqual(result.terminal_status, "DONE")
        self.assertEqual(verifications, 2)
        self.assertEqual(result.metrics["actionability"]["repeated_finish_count"], 0)


class ToolTimeoutUxTests(unittest.TestCase):
    def test_timeout_observation_states_the_escape_hatch(self):
        # G6-TaskA-att1 died on a TIMEOUT with no guidance. The unknown outcome
        # must name the applied timeout and the way out.
        from veritas.tools import ToolRuntime as Runtime

        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            runtime = Runtime(root, allow_commands=True, max_command_timeout_s=10)
            observation = runtime.call("run_command", {"argv": ["python", "-c", "import time; time.sleep(3)"], "timeout_s": 1})
        self.assertEqual(observation.status, ObservationStatus.OUTCOME_UNKNOWN)
        self.assertEqual(observation.error_class, "TIMEOUT")
        self.assertEqual((observation.data or {}).get("timeout_s"), 1)
        hint = (observation.data or {}).get("hint", "")
        self.assertIn("retry with a larger timeout_s", hint)
        self.assertIn("up to 10s", hint)

    def test_run_tests_default_timeout_gives_suites_room(self):
        from veritas.tools import ToolRuntime as Runtime

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "slow_test.py").write_text(
                "import time\nimport unittest\n\nclass T(unittest.TestCase):\n"
                "    def test_slow(self):\n        time.sleep(2)\n",
                encoding="utf-8",
            )
            runtime = Runtime(root, allow_commands=True)
            observation = runtime.call("run_tests", {"commands": [["python", "-m", "unittest", "-q", "slow_test"]]})
        # 2s suite passes under the 300s default; the old 120s->60s-era defaults
        # were the cliff that killed real runs
        self.assertEqual(observation.status, ObservationStatus.SUCCEEDED)


    def test_new_read_evidence_reopens_the_finish_path(self):
        # the mandated legal scenario: finish rejected because C1 lacks evidence
        # -> a fresh read obtains that evidence -> the next finish must reach
        # the verifier again (not be mechanically refused for "no edit/test")
        decisions = [
            read(),
            finish("file:notes.md"),  # rejected: notes.md never observed
            read("notes.md"),         # NEW verifier-relevant evidence
            finish("file:notes.md"),  # must reach the verifier
        ]
        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            (root / "README.md").write_text("fixture\n", encoding="utf-8")
            (root / "notes.md").write_text("the missing criterion evidence\n", encoding="utf-8")
            store = StateStore(root / "state.sqlite3")
            try:
                result = scoped_runner(fixture_scope, ScriptedActor(decisions), ToolRuntime(root), store).run(make_spec(str(root)))
                verifications = sum(1 for event in store.events(run_id=result.run_id) if event["event_type"] == "VERIFICATION")
            finally:
                store.close()
        self.assertEqual(result.terminal_status, "DONE")
        self.assertEqual(verifications, 2)
        self.assertEqual(result.metrics["actionability"]["repeated_finish_count"], 0)

    def test_unchanged_reread_does_not_reopen_the_finish_path(self):
        # a receipt re-read carries the SAME evidence ref - it is not new
        # verifier-relevant evidence, so the refusal discipline still applies
        decisions = [
            read(),
            finish("file:MISSING.md"),  # rejected
            read(),                     # unchanged receipt of README
            finish("file:MISSING.md"),  # refused without re-running the verifier
            finish("file:MISSING.md"),  # third consecutive claim -> blocked
        ]
        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            (root / "README.md").write_text("fixture\n", encoding="utf-8")
            store = StateStore(root / "state.sqlite3")
            try:
                result = scoped_runner(fixture_scope, ScriptedActor(decisions), ToolRuntime(root), store).run(make_spec(str(root)))
                verifications = sum(1 for event in store.events(run_id=result.run_id) if event["event_type"] == "VERIFICATION")
            finally:
                store.close()
        self.assertEqual(result.terminal_status, "BLOCKED")
        self.assertEqual(result.summary, "repeated ungrounded finish without new evidence")
        self.assertEqual(verifications, 1)


if __name__ == "__main__":
    unittest.main()

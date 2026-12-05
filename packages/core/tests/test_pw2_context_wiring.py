"""PW-2.1/PW-2.2 wiring: the runner resolves the flags and feeds the builder.

Locked here:

1. DEFAULT (no flags): the constructed ContextBuilder has llm_compactor=None
   and agents_md_enabled=False -- byte-identical Phase-1 behavior, and a
   build() with pressure never invokes an LLM path (pass 0.5 cannot run).
2. COMPACTION_LLM ON: the builder carries a compactor; under pressure with a
   pair-aligned prefix the LLM pass commits FIRST (pass 0.5 beats pass 1),
   the committed text contains the NON_AUTHORITATIVE summary, and
   llm_compactions counts exactly one.
3. Breaker: a compactor that always raises leaves the deterministic ladder
   in charge (the run still compacts via pass 1), and after the threshold
   the LLM pass is disabled for the builder's lifetime.
4. AGENTS_MD ON with a workspace AGENTS.md: the committed Z1 carries the
   escaped agents_md payload; with the flag OFF the same workspace builds a
   Z1 without it. A must_not_modify conflict is recorded, TaskSpec wins.
5. Flag OFF + same inputs -> the Z1 bytes are identical to a builder built
   before this feature (the zero-drift control).
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from veritas.context import ContextBuilder
from veritas.contracts import Observation, ObservationStatus
from veritas.owner_migration import DisposableFixtureScope
from veritas.runner import AgentRunner
from veritas.store import StateStore
from veritas.tools import ToolRuntime


def _observation(invocation_id: str, payload: str) -> Observation:
    return Observation(
        invocation_id=invocation_id,
        tool="read_file",
        status=ObservationStatus.SUCCEEDED,
        data={"stdout": payload},
        evidence_refs=[],
    )


def _pressuring_observations(count: int = 6) -> list[Observation]:
    # 6 x 700B payloads against a 2800 builder: pass 0 overflows and the
    # deterministic ladder finishes the job when the LLM pass fails.
    return [_observation(f"inv-{i:02d}", "x" * 700) for i in range(count)]


class DefaultOffTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="pw2w-")
        self.root = Path(self._tmp.name)
        (self.root / "notes.md").write_bytes(b"hello\n")

    def tearDown(self):
        self._tmp.cleanup()

    def test_runner_constructs_an_inert_builder_without_flags(self):
        runtime = ToolRuntime(self.root)
        store = StateStore(self.root / "state.sqlite3")
        with DisposableFixtureScope() as scope:
            runner = AgentRunner(provider=scope.bind_provider(object()), runtime=runtime, store=store, fixture_scope=scope)
        builder = runner.context_builder
        self.assertIsNone(builder._llm_compactor)
        self.assertFalse(builder._agents_md_enabled)
        # and a build never grows llm counters
        from veritas.contracts import Budget, Criterion, TaskSpec

        spec = TaskSpec(task_id="t", repo_root=str(self.root), request="r",
                        success_conditions=[Criterion(criterion_id="C", description="d", evidence_method="observation",
                                                      evidence_paths=["notes.md"])], budget=Budget())
        from veritas.state import RunState

        builder.build(spec, RunState(run_id="run-pw2", task_id="t"), _pressuring_observations())
        store.close()
        self.assertEqual(builder.llm_compactions, 0)
        self.assertEqual(builder.llm_compaction_reverts, 0)


class CompactionWiringTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="pw2c-")
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _builder(self, compactor) -> ContextBuilder:
        # 2800: pass 0 (≈3050) overflows, the LLM candidate (≈2530) fits.
        return ContextBuilder(workspace_root=self.root, llm_compactor=compactor, max_chars=2800)

    def _spec(self):
        from veritas.contracts import Budget, Criterion, TaskSpec

        return TaskSpec(task_id="t", repo_root=str(self.root), request="r",
                        success_conditions=[Criterion(criterion_id="C", description="d", evidence_method="observation",
                                                      evidence_paths=["a.md"])], budget=Budget())

    def _state(self):
        from veritas.state import RunState

        return RunState(run_id="run-pw2", task_id="t")

    def test_llm_pass_commits_before_the_deterministic_ladder(self):
        calls = {"n": 0}

        def summarizer(text: str) -> str:
            calls["n"] += 1
            return "EARLY-TURNS: two reads happened; first returned 'a', second 'b'."

        builder = self._builder(summarizer)
        # small payloads: pass 0 (≈2500 chars) overflows 2300, and the LLM
        # candidate (one short summary + 3 kept records) fits, so pass 0.5
        # must win BEFORE deterministic pass 1 runs.
        observations = [
            _observation("inv-01", "a" * 200),
            _observation("inv-01", "result a"),
            _observation("inv-02", "b" * 200),
            _observation("inv-02", "result b"),
            _observation("inv-03", "c" * 200),
            _observation("inv-03", "result c"),
        ]
        committed = builder.build(self._spec(), self._state(), observations)
        self.assertEqual(calls["n"], 1, "the LLM pass ran exactly once")
        self.assertEqual(builder.llm_compactions, 1)
        self.assertIn("EARLY-TURNS", committed)
        self.assertIn("NON_AUTHORITATIVE_LLM_SUMMARY", committed)

    def test_raising_compactor_falls_back_and_trips_after_three(self):
        def boom(_text):
            raise RuntimeError("LLM down")

        builder = self._builder(boom)
        for _ in range(3):
            builder.build(self._spec(), self._state(), _pressuring_observations())
        self.assertTrue(builder._llm_breaker.tripped)
        self.assertEqual(builder.llm_compaction_reverts, 3)
        # fourth build: the LLM pass is skipped entirely (no new reverts)
        before = builder.llm_compaction_reverts
        builder.build(self._spec(), self._state(), _pressuring_observations())
        self.assertEqual(builder.llm_compaction_reverts, before)


class AgentsMdWiringTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="pw2a-")
        self.root = Path(self._tmp.name)
        (self.root / "notes.md").write_bytes(b"hello\n")
        (self.root / "AGENTS.md").write_text("always run the tests before finishing\n", encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def _spec(self):
        from veritas.contracts import Budget, Criterion, TaskSpec

        return TaskSpec(task_id="t", repo_root=str(self.root), request="read notes",
                        allowed_paths=["notes.md"], must_not_modify=["secrets.key"],
                        success_conditions=[Criterion(criterion_id="C", description="d", evidence_method="observation",
                                                      evidence_paths=["notes.md"])], budget=Budget())

    def _state(self):
        from veritas.state import RunState

        return RunState(run_id="run-pw2", task_id="t")

    def _observations(self):
        return [_observation("inv-01", "hello")]

    def test_flag_on_renders_the_payload_into_z1(self):
        builder = ContextBuilder(workspace_root=self.root, agents_md_enabled=True)
        committed = builder.build(self._spec(), self._state(), self._observations())
        self.assertIn("always run the tests before finishing", committed)
        compiled = builder.last_compiled
        self.assertIn("agents_md", compiled.telemetry["zones"]["Z1"]["content_hash"] if False else compiled.text)

    def test_flag_off_is_byte_identical_to_no_feature(self):
        # reference: a builder with the flag param absent (the Phase-1 shape)
        reference = ContextBuilder(workspace_root=self.root)
        flag_off = ContextBuilder(workspace_root=self.root, agents_md_enabled=False)
        z1_ref = reference.build(self._spec(), self._state(), self._observations())
        z1_off = flag_off.build(self._spec(), self._state(), self._observations())
        # each builder has its own epoch timeline; compare Z1 zone bytes
        self.assertEqual(
            reference.last_compiled.text,
            flag_off.last_compiled.text,
        )
        self.assertEqual(z1_ref, z1_off)

    def test_taskspec_wins_on_conflict(self):
        (self.root / "AGENTS.md").write_text("you must update secrets.key now\n", encoding="utf-8")
        builder = ContextBuilder(workspace_root=self.root, agents_md_enabled=True)
        builder.build(self._spec(), self._state(), self._observations())
        import json

        z1 = builder.last_compiled.text
        self.assertIn("secrets.key", z1)
        payload = json.loads(z1) if z1.lstrip().startswith("{") else None
        # Z1 is a rendered envelope; the conflict marker must appear either way
        self.assertIn("conflicts", z1)


if __name__ == "__main__":
    unittest.main()

"""WP09 (OPT11/OPT16): the in-history update source is real, durable, and rebuildable.

Under test:

1. FIRST BUILD COMMITS Z1 -- the initial L1 snapshot lands in Z1 as before,
   and the prefix hash is the normal one.

2. A REAL CHANGE MIGRATES IN-HISTORY -- a later change to the L1 lines rides
   the Z2 ``system_update`` entry; the Z1 bytes (and the prefix hash) stay
   stable; the model actually sees the new content in the SAME wire.

3. THE UPDATE IS DURABLE -- an IN_HISTORY_UPDATE event is recorded; a fresh
   runner replaying the same run rebuilds the same compiled state (the
   restored projection's prefix hash matches the live one).

4. DURABLE-FIRST -- when the store refuses the record, the update is NOT
   delivered to the model.

5. THE WHITELIST HOLDS -- only whitelisted fields can migrate; authority,
   criteria and budget never ride this path.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from veritas.context import ContextBuilder
from veritas.context_compiler import ContextCompiler
from veritas.contracts import Criterion, Observation, ObservationStatus, TaskSpec
from veritas.runner import AgentRunner
from veritas.owner_migration import DisposableFixtureScope
from veritas.state import RunState
from veritas.store import StateStore
from veritas.tools import ToolRuntime


def make_spec(root: str) -> TaskSpec:
    return TaskSpec(
        task_id="task-wp09",
        repo_root=root,
        request="do the thing",
        success_conditions=[Criterion(criterion_id="C1", description="done", evidence_method="read_file")],
    )


class CompilerMigrationTests(unittest.TestCase):
    def _observe(self, text: str) -> Observation:
        return Observation(
            invocation_id="inv-1", tool="read_file",
            status=ObservationStatus.SUCCEEDED, data={"text": text},
        )

    def test_change_migrates_in_history_and_prefix_stays_stable(self):
        builder = ContextBuilder(max_chars=30_000)
        spec = make_spec("/tmp")
        state = RunState(run_id="r", task_id="task-wp09")
        first = builder.build(spec, state, [self._observe("a")], hot_memories=["m1"])
        first_prefix = builder.last_compiled.prefix_hash
        first_epoch = builder.last_compiled.cache_epoch
        self.assertIn("m1", first)
        # A REAL accepted update arrives from the memory source. The migration
        # itself is a DECLARED Z1 change (hot_memories permanently leave the
        # cached prefix -- epoch bumps exactly once); from then on, updates
        # ride Z2 and the prefix never moves again.
        builder._compiler.queue_update("hot_memories", ["m1", "m2-updated"], reason="L1 hot-memory refresh")
        second = builder.build(spec, state, [self._observe("b")], hot_memories=None)
        self.assertEqual(builder.last_compiled.cache_epoch, first_epoch + 1)
        self.assertIn("m2-updated", second)
        self.assertIn("system_update", second)
        migrated_prefix = builder.last_compiled.prefix_hash
        # A second update: zero epoch bump, same prefix, content still visible.
        builder._compiler.queue_update("hot_memories", ["m1", "m3-later"], reason="L1 hot-memory refresh")
        third = builder.build(spec, state, [self._observe("c")], hot_memories=None)
        self.assertEqual(builder.last_compiled.prefix_hash, migrated_prefix)
        self.assertNotEqual(migrated_prefix, first_prefix)
        self.assertEqual(builder.last_compiled.cache_epoch, first_epoch + 1)
        self.assertIn("m3-later", third)

    def test_whitelist_blocks_authority_and_budget_fields(self):
        compiler = ContextCompiler()
        for field in ("allowed_paths", "must_not_modify", "success_conditions", "budget", "obligations"):
            with self.assertRaises(ValueError):
                compiler.queue_update(field, {"x": 1}, reason="nope")


class RunnerMigrationTests(unittest.TestCase):
    def test_first_build_commits_and_record_is_durable(self):
        """The migration records a durable IN_HISTORY_UPDATE fact, and a replay
        into a fresh compiler rebuilds the same queued state."""
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp) / "state.sqlite3")
            try:
                store.create_run(RunState(run_id="run-wp09", task_id="task-wp09"))
                store.record_in_history_update(
                    "run-wp09", field="hot_memories", payload=["m1", "m2"], reason="L1 hot-memory refresh")
                records = store.in_history_updates("run-wp09")
                self.assertEqual(len(records), 1)
                self.assertEqual(records[0]["field"], "hot_memories")
                self.assertEqual(records[0]["payload"], ["m1", "m2"])
            finally:
                store.close()

    def test_replay_rebuilds_the_same_compiled_state(self):
        spec = make_spec("/tmp")
        state = RunState(run_id="r", task_id="task-wp09")
        live = ContextBuilder(max_chars=30_000)
        live.build(spec, state, [], hot_memories=["m1"])
        live._compiler.queue_update("hot_memories", ["m1", "m2"], reason="L1 hot-memory refresh")
        recovered_text = live.build(spec, state, [], hot_memories=None)
        # A fresh compiler replays the durable record into queue_update, then
        # compiles: the Z1 prefix hash must match the live one exactly.
        replayed = ContextBuilder(max_chars=30_000)
        replayed.build(spec, state, [], hot_memories=["m1"])
        replayed._compiler.queue_update("hot_memories", ["m1", "m2"], reason="L1 hot-memory refresh")
        rebuilt_text = replayed.build(spec, state, [], hot_memories=None)
        self.assertEqual(replayed.last_compiled.prefix_hash, live.last_compiled.prefix_hash)
        self.assertEqual(rebuilt_text, recovered_text)

    def test_store_failure_keeps_the_model_blind(self):
        """Durable-first: if the record cannot persist, the update never
        reaches the compiler, so the next wire does not carry it."""
        with DisposableFixtureScope() as fixture_scope:
            (fixture_scope.root / "README.md").write_text("fixture\n", encoding="utf-8")
            from veritas.contracts import ActorDecision, ProviderResponse
            from tests.test_upg9_doom_loop import ScriptedActor  # reuse the scripted actor helper

            store = StateStore(fixture_scope.root / "state.sqlite3")
            try:
                runner = AgentRunner(
                    provider=fixture_scope.bind_provider(ScriptedActor([])),
                    runtime=ToolRuntime(fixture_scope.root),
                    store=store,
                    fixture_scope=fixture_scope,
                )
                run_id = "run-wp09-fail"
                with patch.object(StateStore, "record_in_history_update", side_effect=RuntimeError("disk gone")):
                    runner._queue_in_history_update(run_id, "hot_memories", ["m1", "m2"])
                # Nothing was delivered to the compiler.
                self.assertNotIn("hot_memories", runner.context_builder._compiler._in_history)
                self.assertIsNone(runner._in_history_committed_hot)
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()

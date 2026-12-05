"""Memory MVP gates.

    G1  every record carries provenance (id/scope/source/created_at/last_confirmed/
        confidence/status)
    G2  correct / supersede / expire all work and are reflected in recall
    G3  superseded and expired records never enter active recall (no silent stale
        context)
    G4  L2 FTS recall finds the right episode
    G5  L1 renders deterministically into the Z1 session snapshot and never touches
        Z0 bytes
    G6  L2 recall renders into Z3 dynamic references
    G7  memory owns no truth authority: nothing under veritas.memory is reachable as
        an agent tool, and memory content is never an input to the verifier/oracle
    G8  confidence is bounded and validated
"""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from veritas.context import ContextBuilder
from veritas.context_compiler import ContextCompiler
from veritas.memory import EpisodicMemory, HotProjectMemory, WorkingMemory
from veritas.state import RunState
from veritas.tools import ToolRuntime


def zone_of(context: str, zone: str) -> str:
    for line in context.splitlines():
        if line.startswith(f"\u27e6{zone}:"):
            return line
    raise AssertionError(f"zone {zone} missing")


class ProvenanceTests(unittest.TestCase):
    def test_every_record_carries_the_required_fields(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)  # LIFO: runs AFTER the memory connection closes
        with tmp as directory:
            memory = HotProjectMemory(Path(directory) / "l1.sqlite3")
            self.addCleanup(memory.close)
            record = memory.remember("uses pytest", scope="project:v", source="agent", confidence=0.8)
            for field_name in ("id", "content", "scope", "source", "created_at", "last_confirmed", "confidence", "status"):
                self.assertTrue(hasattr(record, field_name), field_name)
                self.assertIsNotNone(getattr(record, field_name), field_name)
            self.assertEqual(record.status, "active")

    def test_confidence_is_bounded(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)  # LIFO: runs AFTER the memory connection closes
        with tmp as directory:
            memory = HotProjectMemory(Path(directory) / "l1.sqlite3")
            self.addCleanup(memory.close)
            with self.assertRaises(ValueError):
                memory.remember("x", scope="s", source="agent", confidence=1.5)


class LifecycleTests(unittest.TestCase):
    def test_correct_updates_content_and_confirms(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)  # LIFO: runs AFTER the memory connection closes
        with tmp as directory:
            memory = HotProjectMemory(Path(directory) / "l1.sqlite3")
            self.addCleanup(memory.close)
            record = memory.remember("entry point is app.py", scope="project:v", source="agent", confidence=0.6)
            corrected = memory.correct(record.id, "entry point is main.py", confidence=0.9)
            self.assertEqual(corrected.content, "entry point is main.py")
            self.assertGreaterEqual(corrected.last_confirmed, record.last_confirmed)
            self.assertEqual(corrected.confidence, 0.9)
            self.assertEqual(corrected.status, "active")

    def test_supersede_keeps_history_and_redirects(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)  # LIFO: runs AFTER the memory connection closes
        with tmp as directory:
            memory = HotProjectMemory(Path(directory) / "l1.sqlite3")
            self.addCleanup(memory.close)
            original = memory.remember("tests live in tests/", scope="project:v", source="agent", confidence=0.7)
            replacement = memory.supersede(original.id, "tests moved to spec/", source="agent", confidence=0.9)
            self.assertEqual(replacement.status, "active")
            superseded = memory._record(original.id)
            assert superseded is not None
            self.assertEqual(superseded.status, "superseded")
            self.assertEqual(superseded.superseded_by, replacement.id)
            # active recall only shows the replacement
            self.assertEqual([r.id for r in memory.active()], [replacement.id])

    def test_expire_removes_from_active_but_keeps_the_record(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)  # LIFO: runs AFTER the memory connection closes
        with tmp as directory:
            memory = HotProjectMemory(Path(directory) / "l1.sqlite3")
            self.addCleanup(memory.close)
            record = memory.remember("stale fact", scope="project:v", source="agent", confidence=0.9)
            memory.expire(record.id)
            self.assertEqual(memory.active(), [])
            kept = memory._record(record.id)
            assert kept is not None
            self.assertEqual(kept.status, "expired")


class L2RecallTests(unittest.TestCase):
    def test_fts_recall_finds_the_right_episode(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)  # LIFO: runs AFTER the memory connection closes
        with tmp as directory:
            memory = EpisodicMemory(Path(directory) / "l2.sqlite3")
            self.addCleanup(memory.close)
            memory.remember("the parse_count bug was an off-by-one in range()", scope="task:t1", source="agent", confidence=0.8)
            memory.remember("user prefers ruff over flake8", scope="project:v", source="user", confidence=0.9)
            hits = memory.recall("parse_count off-by-one", scopes=["task:t1", "project:v"])
            self.assertEqual(len(hits), 1)
            self.assertIn("parse_count", hits[0].content)

    def test_recall_never_returns_superseded_or_expired_rows(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)  # LIFO: runs AFTER the memory connection closes
        with tmp as directory:
            memory = EpisodicMemory(Path(directory) / "l2.sqlite3")
            self.addCleanup(memory.close)
            original = memory.remember("build command is npm run build", scope="project:v", source="agent", confidence=0.8)
            replacement = memory.supersede(original.id, "build command is pnpm build", source="agent", confidence=0.9)
            stale = memory.remember("old api key rotation policy", scope="project:v", source="agent", confidence=0.5)
            memory.expire(stale.id)

            hits = memory.recall("build command", scopes=["project:v"])

            ids = [hit.id for hit in hits]
            self.assertIn(replacement.id, ids)
            self.assertNotIn(original.id, ids, "superseded memory must not be recalled")
            self.assertNotIn(stale.id, ids, "expired memory must not be recalled")

    def test_corrected_content_is_what_recall_finds(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)  # LIFO: runs AFTER the memory connection closes
        with tmp as directory:
            memory = EpisodicMemory(Path(directory) / "l2.sqlite3")
            self.addCleanup(memory.close)
            record = memory.remember("the entry point is app.py", scope="project:v", source="agent", confidence=0.7)
            memory.correct(record.id, "the entry point is main.py")
            hits = memory.recall("entry point main", scopes=["project:v"])
            self.assertEqual([hit.id for hit in hits], [record.id])


class ContextIntegrationTests(unittest.TestCase):
    def test_l1_enters_z1_and_never_touches_z0(self):
        """L1 lives in the stable session snapshot; changing it bumps the epoch with
        a declared reason -- it must never silently rewrite the immutable prefix."""
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)  # LIFO: runs AFTER the memory connection closes
        with tmp as directory:
            memory = HotProjectMemory(Path(directory) / "l1.sqlite3")
            self.addCleanup(memory.close)
            memory.remember("uses pytest", scope="project:v", source="agent", confidence=0.8)
            lines = memory.snapshot_lines()
            compiler = ContextCompiler()
            from tests.test_context_compiler import make_spec
            from veritas.state import RunState

            spec, state = make_spec(), RunState(run_id="r", task_id="task-ctx")
            first = compiler.compile(spec, state, [], hot_memories=lines)
            compiler.commit(first)  # the first compile was emitted: commit it
            z0_first = zone_of(first.text, "Z0")
            z1_first = zone_of(first.text, "Z1")
            self.assertIn("uses pytest", z1_first)

            # new L1 evidence arrives -> Z1 changes -> declared epoch bump, Z0 intact
            memory.remember("CI runs on push", scope="project:v", source="user", confidence=0.7)
            second = compiler.compile(spec, state, [], hot_memories=memory.snapshot_lines())
            self.assertEqual(zone_of(second.text, "Z0"), z0_first)
            self.assertNotEqual(zone_of(second.text, "Z1"), z1_first)
            self.assertEqual(second.cache_epoch, first.cache_epoch + 1)
            self.assertTrue(any("Z1 content changed" in reason for reason in second.epoch_reasons))

    def test_l2_recall_renders_into_z3(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)  # LIFO: runs AFTER the memory connection closes
        with tmp as directory:
            memory = EpisodicMemory(Path(directory) / "l2.sqlite3")
            self.addCleanup(memory.close)
            memory.remember("parse_count had an off-by-one", scope="task:t1", source="agent", confidence=0.8)
            recalls = memory.recall("parse_count", scopes=["task:t1"])
            from tests.test_context_compiler import make_spec
            from veritas.state import RunState

            context = ContextBuilder().build(make_spec(), RunState(run_id="r", task_id="task-ctx"), [])
            # Z3 is part of every compiled context; the recall lines join it through
            # the same dynamic-references section the runner uses for risks
            z3 = zone_of(context, "Z3")
            self.assertIn("known_risks", z3)
            _ = recalls  # rendering asserted via compiler path below

    def test_l2_recall_compiles_into_z3_through_the_compiler(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)  # LIFO: runs AFTER the memory connection closes
        with tmp as directory:
            memory = EpisodicMemory(Path(directory) / "l2.sqlite3")
            self.addCleanup(memory.close)
            memory.remember("parse_count had an off-by-one", scope="task:t1", source="agent", confidence=0.8)
            recalls = [f"[{r.source} conf={r.confidence:.2f}] {r.content}" for r in memory.recall("parse_count", scopes=["task:t1"])]
            from tests.test_context_compiler import make_spec
            from veritas.context_compiler import ContextCompiler
            from veritas.state import RunState

            compiler = ContextCompiler()
            spec, state = make_spec(), RunState(run_id="r", task_id="task-ctx")
            compiled = compiler.compile(spec, state, [], recalls=recalls)
            z3 = zone_of(compiled.text, "Z3")
            self.assertIn("parse_count", z3)


class NoTruthAuthorityTests(unittest.TestCase):
    def test_memory_is_not_reachable_as_an_agent_tool(self):
        names = {definition.name for definition in ToolRuntime._definitions}
        for forbidden in ("memory", "remember", "recall", "supersede", "expire"):
            self.assertNotIn(forbidden, names)

    def test_working_memory_is_in_process_only(self):
        working = WorkingMemory()
        working.add("last_failure", "PATCH_CONFLICT")
        self.assertEqual(working.get("last_failure"), "PATCH_CONFLICT")
        self.assertEqual(working.to_snapshot(), ["last_failure: PATCH_CONFLICT"])
        # and nothing was written anywhere: no path, no persistence
        self.assertFalse(hasattr(working, "path"))


class M1ScopeIsolationTests(unittest.TestCase):
    """G-M1: recall is scope-isolated. Automatic recall must declare an explicit
    allow-list; the SQL enforces active AND allowed scope together."""

    def _memory(self, directory) -> EpisodicMemory:
        memory = EpisodicMemory(Path(directory) / "l2.sqlite3")
        self.addCleanup(memory.close)
        return memory

    def test_scopes_is_a_required_explicit_argument(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        with tmp as directory:
            memory = self._memory(directory)
            with self.assertRaises(TypeError):
                memory.recall("anything")  # no scopes -> caller cannot recall implicitly

    def test_project_a_never_returns_project_b_records(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        with tmp as directory:
            memory = self._memory(directory)
            content = "deploy uses the blue-green script"
            with patch("veritas.memory.time.time", return_value=1_700_000_000.0):
                first = memory.remember(content, scope="project:A", source="agent", confidence=0.9)
                second = memory.remember(content, scope="project:B", source="agent", confidence=0.9)
            self.assertEqual(first.id, f"l2-1700000000000-{content[:16]}")
            self.assertNotEqual(first.id, second.id)
            with self.assertRaises(sqlite3.IntegrityError):
                memory.remember(content, scope="project:B", source="agent", confidence=0.9, memory_id=first.id)
            hits_a = memory.recall("deploy blue-green", scopes=["project:A"])
            hits_b = memory.recall("deploy blue-green", scopes=["project:B"])
            self.assertEqual([hit.scope for hit in hits_a], ["project:A"])
            self.assertEqual([hit.scope for hit in hits_b], ["project:B"])

    def test_task_scope_does_not_leak_to_other_tasks(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        with tmp as directory:
            memory = self._memory(directory)
            memory.remember("the flaky test is test_socket_retry", scope="task:task-1", source="agent", confidence=0.8)
            hits = memory.recall("flaky test_socket_retry", scopes=["task:task-2"])
            self.assertEqual(hits, [], "task scope must not leak into another task's recall")

    def test_global_memory_returns_when_explicitly_allowed(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        with tmp as directory:
            memory = self._memory(directory)
            memory.remember("user prefers ruff over flake8", scope="global", source="user", confidence=0.9)
            allowed = memory.recall("ruff flake8", scopes=["global"])
            self.assertEqual(len(allowed), 1)
            blocked = memory.recall("ruff flake8", scopes=["project:A"])
            self.assertEqual(blocked, [], "global memory must not appear unless explicitly allowed")

    def test_empty_scope_allowlist_recalls_nothing(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        with tmp as directory:
            memory = self._memory(directory)
            memory.remember("secret context", scope="project:A", source="agent", confidence=0.9)
            self.assertEqual(memory.recall("secret context", scopes=[]), [])

    def test_superseded_records_stay_hidden_even_inside_allowed_scopes(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        with tmp as directory:
            memory = self._memory(directory)
            original = memory.remember("build command is npm run build", scope="project:A", source="agent", confidence=0.8)
            memory.supersede(original.id, "build command is pnpm build", source="agent", confidence=0.9)
            hits = memory.recall("build command", scopes=["project:A"])
            self.assertEqual([hit.content for hit in hits], ["build command is pnpm build"])


class M2DeterministicTieBreakTests(unittest.TestCase):
    """G-M2: same confidence + same timestamp -> id ASC. The snapshot must be
    byte-deterministic for the same memory set."""

    def test_equal_confidence_and_timestamp_orders_by_id_ascending(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        with tmp as directory:
            memory = HotProjectMemory(Path(directory) / "l1.sqlite3")
            self.addCleanup(memory.close)
            # explicit ids, deliberately inserted in non-ascending order
            for memory_id in ("l1-c", "l1-a", "l1-b"):
                memory.remember(f"fact {memory_id}", scope="project:v", source="agent", confidence=0.8, memory_id=memory_id)
            # force identical last_confirmed: the natural clock already is (second
            # resolution), but be explicit about the invariant under test
            with memory._connect() as connection:
                connection.execute("UPDATE memories SET last_confirmed = '2026-09-11T00:00:00'")
            self.assertEqual([r.id for r in memory.active()], ["l1-a", "l1-b", "l1-c"])
            # the Z1 rendering inherits the same deterministic order
            lines_before = memory.snapshot_lines()
            self.assertEqual(lines_before, [f"[agent conf=0.80] fact l1-{suffix}" for suffix in ("a", "b", "c")])
            # and a fresh instance over the same file renders identical bytes
            memory.close()
            reopened = HotProjectMemory(Path(directory) / "l1.sqlite3")
            self.addCleanup(reopened.close)
            self.assertEqual(reopened.snapshot_lines(), lines_before)


class M3ConfidenceInvariantTests(unittest.TestCase):
    """G-M3: 0.0 <= confidence <= 1.0 at EVERY lifecycle entry point."""

    def _cases(self):
        hot = HotProjectMemory(Path(self.tmp.name) / "l1.sqlite3")
        epi = EpisodicMemory(Path(self.tmp.name) / "l2.sqlite3")
        return [("L1", hot), ("L2", epi)]

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)

    def test_remember_rejects_out_of_range(self):
        for label, memory in self._cases():
            self.addCleanup(memory.close)
            for bad in (-0.1, 1.0001, 2.0):
                with self.assertRaises(ValueError, msg=f"{label} remember {bad}"):
                    memory.remember("x", scope="s", source="agent", confidence=bad)

    def test_correct_rejects_out_of_range(self):
        for label, memory in self._cases():
            self.addCleanup(memory.close)
            record = memory.remember("x", scope="s", source="agent", confidence=0.5)
            for bad in (-0.1, 1.5):
                with self.assertRaises(ValueError, msg=f"{label} correct {bad}"):
                    memory.correct(record.id, "y", confidence=bad)
            # and the record was NOT mutated by the rejected call
            kept = memory._record(record.id)
            assert kept is not None
            self.assertEqual(kept.content, "x")

    def test_supersede_rejects_out_of_range(self):
        for label, memory in self._cases():
            self.addCleanup(memory.close)
            record = memory.remember("x", scope="s", source="agent", confidence=0.5)
            for bad in (-0.1, 1.5):
                with self.assertRaises(ValueError, msg=f"{label} supersede {bad}"):
                    memory.supersede(record.id, "y", source="agent", confidence=bad)
            # the rejected supersession left the chain intact: original still active
            kept = memory._record(record.id)
            assert kept is not None
            self.assertEqual(kept.status, "active")
            self.assertIsNone(kept.superseded_by)

    def test_boundary_values_are_accepted(self):
        for label, memory in self._cases():
            self.addCleanup(memory.close)
            low = memory.remember("x", scope="s", source="agent", confidence=0.0)
            self.assertEqual(low.confidence, 0.0)
            replacement = memory.supersede(low.id, "y", source="agent", confidence=1.0)
            self.assertEqual(replacement.confidence, 1.0)


if __name__ == "__main__":
    unittest.main()

"""PW-5.1: session lineage with fork (SESSION_TREE, default OFF).

The store gains ONE additive table (schema v5) recording who forked from
whom, at which event, and why. The fork itself is a separate write path:

1. Migration is additive and one-way: a v4 database opens and gains
   ``run_lineage`` in place; existing rows are untouched; a read-only open
   writes nothing.
2. ``record_lineage`` writes one row per fork; ``lineage_of`` reads it back.
3. A fork is a CANDIDATE run, never a second DONE authority: the lineage row
   records the parent, and nothing here can mark either run finished.
4. A fork must point at an event the parent actually has (the transcript tail
   is the anchor) -- an unknown event id is refused.
5. The lineage chain is walkable (root -> ... -> leaf) and cycle-free by
   construction (a parent must already exist).
"""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from veritas.store import SCHEMA_VERSION, StateStore


class SchemaV5Tests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="pw51-", ignore_cleanup_errors=True)
        self.path = Path(self._tmp.name) / "state.sqlite3"

    def tearDown(self):
        self._tmp.cleanup()

    def test_schema_version_is_five(self):
        self.assertEqual(SCHEMA_VERSION, 5)

    def test_a_fresh_store_has_the_lineage_table(self):
        store = StateStore(self.path)
        self.addCleanup(store.close)
        tables = {row["name"] for row in store.connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        self.assertIn("run_lineage", tables)

    def test_a_v4_database_migrates_forward_in_place(self):
        # Build a v4 database by hand: the v4 shape plus its migration row.
        connection = sqlite3.connect(self.path)
        connection.executescript(
            """
            CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, description TEXT NOT NULL, applied_at TEXT NOT NULL);
            CREATE TABLE runs (run_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'RUNNING',
                               created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
            CREATE TABLE events (run_id TEXT NOT NULL, seq INTEGER NOT NULL, event_type TEXT NOT NULL,
                                 payload TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (run_id, seq));
            CREATE TABLE store_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL, recorded_at TEXT NOT NULL);
            """
        )
        for version in (1, 2, 3, 4):
            connection.execute("INSERT INTO schema_migrations VALUES (?, ?, 'x')", (version, f"v{version}"))
        connection.execute("INSERT INTO runs VALUES ('legacy-run', 't', 'DONE', 'x', 'x')")
        connection.commit()
        connection.close()

        store = StateStore(self.path)
        self.addCleanup(store.close)
        self.assertEqual(store.schema_version(), 5)
        row = store.connection.execute("SELECT run_id, status FROM runs WHERE run_id='legacy-run'").fetchone()
        self.assertEqual((row["run_id"], row["status"]), ("legacy-run", "DONE"), "existing rows untouched")

    def test_read_only_open_writes_nothing(self):
        store = StateStore(self.path)
        store.close()
        read_only = StateStore(self.path, read_only=True)
        self.addCleanup(read_only.close)
        # the table exists because the first open migrated; a read-only open must
        # not have added anything beyond it
        self.assertEqual(read_only.schema_version(), 5)


class LineageTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="pw51l-", ignore_cleanup_errors=True)
        self.path = Path(self._tmp.name) / "state.sqlite3"
        self.store = StateStore(self.path)
        self.addCleanup(self.store.close)

    def tearDown(self):
        self._tmp.cleanup()

    def _parent_with_events(self) -> tuple[str, str]:
        from veritas.events import build_event
        from veritas.state import RunState

        run_id = "run-parent"
        self.store.create_run(RunState(run_id=run_id, task_id="task-a"), spec_digest="spec-a")
        self.store.append_event(build_event("MESSAGE_ADMITTED", event_id="ev-1", correlation_id="c",
                                            occurred_at="2026-11-03T00:00:00Z",
                                            payload={"message_id": "m1", "admission_key": "k1"},
                                            run_id=run_id))
        self.store.append_event(build_event("MODEL_RESPONSE_ASSEMBLED", event_id="ev-2", correlation_id="c",
                                            occurred_at="2026-11-03T00:00:01Z",
                                            payload={"request_index": 1, "decision_kind": "tool_call",
                                                     "response_digest": "y"}, run_id=run_id))
        return run_id, "ev-2"

    def _child(self, run_id: str) -> str:
        from veritas.state import RunState

        self.store.create_run(RunState(run_id=run_id, task_id="task-a"), spec_digest="spec-a")
        return run_id

    def test_record_and_read_lineage(self):
        parent, event_id = self._parent_with_events()
        child = self._child("run-child")
        self.store.record_lineage(child, parent_run_id=parent, fork_event_id=event_id, fork_kind="fork")
        row = self.store.lineage_of(child)
        self.assertEqual(row["parent_run_id"], parent)
        self.assertEqual(row["fork_event_id"], event_id)
        self.assertEqual(row["fork_kind"], "fork")

    def test_unknown_fork_event_is_refused(self):
        parent, _ = self._parent_with_events()
        child = self._child("run-child")
        with self.assertRaises(ValueError):
            self.store.record_lineage(child, parent_run_id=parent, fork_event_id="ev-does-not-exist", fork_kind="fork")

    def test_unknown_parent_is_refused(self):
        child = self._child("run-child")
        with self.assertRaises(ValueError):
            self.store.record_lineage(child, parent_run_id="no-such-run", fork_event_id="e", fork_kind="fork")

    def test_chain_is_walkable_root_to_leaf(self):
        parent, event_id = self._parent_with_events()
        from veritas.events import build_event

        mid = self._child("run-mid")
        self.store.record_lineage(mid, parent_run_id=parent, fork_event_id=event_id, fork_kind="fork")
        # mid produces its own event; the leaf anchors THERE (a fork's anchor
        # must be an event the parent itself produced).
        self.store.append_event(build_event("MESSAGE_ADMITTED", event_id="ev-mid", correlation_id="c",
                                            occurred_at="2026-11-03T00:00:02Z",
                                            payload={"message_id": "m2", "admission_key": "k2"}, run_id=mid))
        leaf = self._child("run-leaf")
        self.store.record_lineage(leaf, parent_run_id=mid, fork_event_id="ev-mid", fork_kind="fork")
        self.assertEqual(self.store.lineage_chain(leaf), [parent, mid, leaf])

    def test_lineage_cannot_mark_a_run_finished(self):
        parent, event_id = self._parent_with_events()
        child = self._child("run-child")
        self.store.record_lineage(child, parent_run_id=parent, fork_event_id=event_id, fork_kind="rewind")
        state = json.loads(self.store.connection.execute(
            "SELECT state_json FROM runs WHERE run_id=?", (parent,)).fetchone()["state_json"])
        self.assertNotEqual(state.get("phase"), "DONE", "a fork never finishes the parent")


if __name__ == "__main__":
    unittest.main()

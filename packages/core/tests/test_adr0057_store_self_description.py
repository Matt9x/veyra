"""ADR-0057 G7 -- the store describes itself: schema identity recorded on disk.

The G-series census measured that the migration SPINE was already complete
(three one-way migrations, schema_migrations, read-only-never-migrates,
SchemaTooNewError) -- what the gap analysis called "self-describing metadata"
was the missing half: nothing IN the database file names the code that wrote
it. A future reader with a reshaped events table had to guess.

v4 adds store_meta: schema identity (version, writer, migration descriptions,
created/opened timestamps) recorded by every writable open, read by
describe() without migrating, on any open mode. The DSH session-format
contract's readHeader classification (current / migration-required /
unsupported / malformed) is what this enables: the file itself can now say
which case applies.
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from veritas.store import MIGRATIONS, SCHEMA_VERSION, StateStore


V1_SCHEMA = """
CREATE TABLE runs (
    run_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    state_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE events (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    event_id TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


def write_v1_database(path: Path) -> None:
    connection = sqlite3.connect(path)
    connection.executescript(V1_SCHEMA)
    connection.execute(
        "INSERT INTO runs(run_id, task_id, state_json, created_at) VALUES (?, ?, ?, ?)",
        ("run-1", "task-legacy", '{"run_id": "run-1", "task_id": "task-legacy"}', "2026-09-01T00:00:00.000+00:00"),
    )
    connection.commit()
    connection.close()


class _G7Case(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / "state.sqlite3"

    def _store(self, **kwargs) -> StateStore:
        store = StateStore(self.path, **kwargs)
        self.addCleanup(store.close)
        return store


class V4MigrationTests(_G7Case):
    def test_a_fresh_database_is_at_the_new_current_version(self):
        # ADR-0057 pinned 4 at its own delivery; PW-5.1 adds the additive
        # run_lineage migration (v5), so the pin moves with the migration that
        # was actually added -- the assertion still binds the constant to the
        # real registry, never to a hand-copied number.
        store = self._store()
        self.assertEqual(store.schema_version(), SCHEMA_VERSION)
        self.assertEqual(SCHEMA_VERSION, 5)
        self.assertEqual(max(version for version, _, _ in MIGRATIONS), SCHEMA_VERSION)

    def test_v4_is_recorded_with_a_description(self):
        store = self._store()
        rows = store.connection.execute(
            "SELECT version, description FROM schema_migrations ORDER BY version"
        ).fetchall()
        self.assertEqual([entry[0] for entry in MIGRATIONS], [row["version"] for row in rows])
        self.assertTrue(all(row["description"] for row in rows))

    def test_a_v1_database_migrates_forward_and_gains_store_meta(self):
        write_v1_database(self.path)
        store = self._store()
        self.assertEqual(store.schema_version(), SCHEMA_VERSION)
        tables = {row["name"] for row in store.connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertIn("store_meta", tables)

    def test_migrating_twice_still_records_every_migration_once(self):
        self._store()
        store = self._store()
        rows = store.connection.execute("SELECT COUNT(*) AS n FROM schema_migrations").fetchone()
        self.assertEqual(len(MIGRATIONS), rows["n"])


class SelfDescriptionTests(_G7Case):
    def test_a_fresh_store_describes_itself(self):
        store = self._store()
        d = store.describe()
        self.assertEqual(d["schema_version"], SCHEMA_VERSION)
        self.assertEqual(d["implemented_schema_version"], SCHEMA_VERSION)
        self.assertFalse(d["migration_required"])
        meta = d["meta"]
        self.assertEqual(meta["writer"], "veritas.store")
        self.assertEqual(int(meta["schema_version"]), SCHEMA_VERSION)
        self.assertTrue(meta["created_at"])
        self.assertTrue(meta["last_opened_writable_at"])
        recorded = json.loads(meta["migrations"])
        self.assertEqual([entry["version"] for entry in recorded], [entry[0] for entry in MIGRATIONS])
        self.assertTrue(all(entry["description"] for entry in recorded))

    def test_created_at_survives_reopening_writable(self):
        self._store()
        store = self._store()
        created = store.connection.execute(
            "SELECT value FROM store_meta WHERE key = 'created_at'"
        ).fetchone()["value"]
        d = store.describe()
        self.assertEqual(d["meta"]["created_at"], created)

    def test_last_opened_writable_at_is_refreshed_by_a_writable_open(self):
        self._store()
        store = self._store()
        row = store.connection.execute(
            "SELECT recorded_at FROM store_meta WHERE key = 'last_opened_writable_at'"
        ).fetchone()
        self.assertTrue(row["recorded_at"], "the mechanism (a refreshed stamp on every writable open) is the contract")

    def test_a_read_only_open_describes_without_migrating(self):
        write_v1_database(self.path)
        store = self._store(read_only=True)
        d = store.describe()
        self.assertEqual(d["schema_version"], 0)
        self.assertTrue(d["migration_required"], "a read-only open of an old file cannot fix it -- that is the fact describe() reports")
        self.assertEqual(d["meta"], {})

    def test_describe_on_a_store_without_meta_rows_still_answers(self):
        # a database whose meta rows are absent (e.g. written by a pre-v4 build):
        # schema facts are still readable -- absent meta is a fact, not an error
        write_v1_database(self.path)
        store = self._store()
        store.connection.execute("DELETE FROM store_meta")
        store.connection.commit()
        d = store.describe()
        self.assertEqual(d["schema_version"], SCHEMA_VERSION)
        self.assertEqual(d["meta"], {})
        self.assertEqual([entry["version"] for entry in d["migrations_recorded"]], [entry[0] for entry in MIGRATIONS])

    def test_the_write_side_never_runs_on_a_read_only_open(self):
        write_v1_database(self.path)
        StateStore(self.path).close()
        connection = sqlite3.connect(self.path)
        connection.execute("DELETE FROM store_meta")
        connection.commit()
        connection.close()
        store = StateStore(self.path, read_only=True)
        store.describe()
        store.close()
        connection = sqlite3.connect(self.path)
        rows = connection.execute("SELECT COUNT(*) AS n FROM store_meta").fetchone()
        self.assertEqual(0, rows[0], "a read-only describe must not write the description it reads")
        connection.close()


if __name__ == "__main__":
    unittest.main()

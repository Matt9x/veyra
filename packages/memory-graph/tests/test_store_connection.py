"""Connection ownership, defensive DB constraints, FTS sync (G14/G15/G16)."""

import os
import sqlite3
import tempfile
import unittest

from veritas_memory_graph import (
    MemoryGraph,
    MemoryGraphClosedError,
    ProvenanceRequiredError,
    StorageIntegrityError,
)
from veritas_memory_graph.store import Store

from common import make_graph


class ConnectionContractTest(unittest.TestCase):
    def test_memory_survives_many_operations(self):
        """G15: ':memory:' persists across arbitrarily many operations on one
        instance (one owned connection)."""
        with make_graph() as mg:
            for i in range(50):
                mg.remember(f"claim number {i}", "global", "benchmark", f"t:{i}",
                            claim_id=f"mc_{i:03d}")
            self.assertEqual(mg.get_claim("mc_049").content, "claim number 49")
            self.assertEqual(mg.verify_invariants().ok, True)

    def test_close_then_use_raises(self):
        """G16: closed graph refuses further operations."""
        mg = make_graph()
        mg.remember("x", "global", "user", "chat:1", claim_id="mc_x")
        mg.close()
        with self.assertRaises(MemoryGraphClosedError):
            mg.get_claim("mc_x")
        with self.assertRaises(MemoryGraphClosedError):
            mg.remember("y", "global", "user", "chat:2")
        with self.assertRaises(MemoryGraphClosedError):
            mg.verify_invariants()
        mg.close()  # idempotent

    def test_context_manager_closes(self):
        with make_graph() as mg:
            mg.remember("x", "global", "user", "chat:1")
            self.assertFalse(mg.closed)
        self.assertTrue(mg.closed)
        with self.assertRaises(MemoryGraphClosedError):
            mg.get_claim("anything")

    def test_file_backed_roundtrip(self):
        """File DB: WAL mode, data survives close + reopen."""
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "graph.sqlite")
            with make_graph(path) as mg:
                mg.remember("persisted fact", "project:p", "file", "f.txt",
                            claim_id="mc_p1")
            with MemoryGraph(path) as mg2:
                claim = mg2.get_claim("mc_p1")
                self.assertEqual(claim.content, "persisted fact")


class DefensiveConstraintTest(unittest.TestCase):
    """G14: raw-SQL inserts must be rejected by the DB layer itself,
    independent of domain validation."""

    def setUp(self):
        self.mg = make_graph()
        self.store = self.mg._store

    def tearDown(self):
        self.mg.close()

    def test_raw_claim_without_source_ref_rejected(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.store._conn.execute(
                "INSERT INTO claims (id, content, scope, source, source_ref, "
                "confidence, status, created_at, observed_at, metadata) "
                "VALUES ('mc_bad', 'c', 'global', 'user', '', 0.5, 'ACTIVE', "
                "'2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '{}')"
            )

    def test_raw_claim_unknown_source_rejected(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.store._conn.execute(
                "INSERT INTO claims (id, content, scope, source, source_ref, "
                "confidence, status, created_at, observed_at, metadata) "
                "VALUES ('mc_bad2', 'c', 'global', 'oracle', 'r', 0.5, "
                "'ACTIVE', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '{}')"
            )

    def test_raw_relation_empty_provenance_rejected(self):
        self.mg.remember("a", "global", "user", "r1", claim_id="mc_a")
        self.mg.remember("b", "global", "user", "r2", claim_id="mc_b")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store._conn.execute(
                "INSERT INTO relations (kind, src_id, dst_id, c_src, c_dst, "
                "confidence, provenance, created_at) "
                "VALUES ('SUPPORTS', 'mc_a', 'mc_b', 'mc_a', 'mc_b', NULL, "
                "'', '2026-01-01T00:00:00Z')"
            )

    def test_raw_relation_nonjson_provenance_rejected(self):
        self.mg.remember("a", "global", "user", "r1", claim_id="mc_a")
        self.mg.remember("b", "global", "user", "r2", claim_id="mc_b")
        if not self.mg.json1_available:
            self.skipTest("JSON1 unavailable; JSON CHECK not installed")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store._conn.execute(
                "INSERT INTO relations (kind, src_id, dst_id, c_src, c_dst, "
                "confidence, provenance, created_at) "
                "VALUES ('SUPPORTS', 'mc_a', 'mc_b', 'mc_a', 'mc_b', NULL, "
                "'not-json', '2026-01-01T00:00:00Z')"
            )

    def test_store_translates_provenance_integrity_errors(self):
        """Store-boundary translation: provenance-shaped IntegrityError ->
        ProvenanceRequiredError; other -> StorageIntegrityError."""
        from veritas_memory_graph.contracts import Claim, Source, Status, MemoryGraphError
        bad = Claim(id="mc_t", content="c", scope="global", source=Source.USER,
                    source_ref="", confidence=0.5, status=Status.ACTIVE,
                    created_at="2026-01-01T00:00:00Z",
                    observed_at="2026-01-01T00:00:00Z")
        with self.assertRaises(ProvenanceRequiredError):
            self.store.insert_claim(bad)
        interval_bad = Claim(
            id="mc_t2", content="c", scope="global", source=Source.USER,
            source_ref="r", confidence=0.5, status=Status.ACTIVE,
            created_at="2026-01-01T00:00:00Z", observed_at="2026-01-01T00:00:00Z",
            valid_from="2026-02-01T00:00:00Z", valid_until="2026-01-01T00:00:00Z",
        )
        with self.assertRaises(StorageIntegrityError):
            self.store.insert_claim(interval_bad)


class FtsSyncTest(unittest.TestCase):
    def test_fts_tracks_inserts_and_updates(self):
        with make_graph() as mg:
            mg.remember("pytest is the runner", "global", "file", "cfg.toml",
                        claim_id="mc_f1")
            rowids = mg._store.fts_rowids()
            self.assertEqual(len(rowids), 1)
            hits = mg._store.fts_search('"pytest"')
            self.assertEqual(len(hits), 1)
            self.assertTrue(mg.verify_invariants().ok)


if __name__ == "__main__":
    unittest.main()

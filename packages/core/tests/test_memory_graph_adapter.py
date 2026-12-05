"""M6A §6 / §22 -- focused MemoryGraph adapter locks.

Two families, both deliberately narrow (no new framework, no re-testing of
MemoryGraph's own suite):

§6  adapter semantics      CASE A..F -- rival->primary, both-sides-primary
                           conflict, occurrence metadata union, resolved
                           conflict, cluster-aware bound, raw content as data
§22 regression locks       the real bugs already found: `content` (not `text`),
                           `source`/`source_ref`, `claims`/`resolution_status`,
                           `validate_scope` living in `veritas_memory_graph.
                           contracts`, and only `ScopeSyntaxError` mapping to
                           MG_SCOPE_REJECTED

Real-MemoryGraph cases are skipped when the v0.1 source tree is not reachable
(set VERITAS_MEMORY_GRAPH_SRC to override the default sibling-project path).
"""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import tempfile
import types
import unittest
from enum import Enum
from pathlib import Path
from unittest import mock

from veritas.memory_graph_adapter import (
    MG_DISABLED,
    MG_PACKAGE_UNAVAILABLE,
    MG_RETRIEVAL_ERROR,
    MG_SCOPE_REJECTED,
    MG_STORE_ABSENT,
    MG_STORE_CORRUPT,
    MG_VERSION_MISMATCH,
    MemoryContextProjector,
    MemoryGraphBackend,
)

# ---------------------------------------------------------------------------
# real MemoryGraph v0.1 availability
# ---------------------------------------------------------------------------

_PLACEHOLDER = Path("/nonexistent-veritas-memory-graph")


def _mg_src() -> Path:
    """Locate the sibling MemoryGraph v0.1 source tree.

    The Veritas repo may be a normal checkout or a linked worktree, so the depth
    to the shared Projects/ directory differs; walk up until the sibling exists.
    ``VERITAS_MEMORY_GRAPH_SRC`` overrides.
    """
    override = os.environ.get("VERITAS_MEMORY_GRAPH_SRC")
    if override:
        return Path(override)
    relative = Path("project-0012-veritas-memory-graph") / "src"
    for ancestor in Path(__file__).resolve().parents:
        candidate = ancestor / relative
        if (candidate / "veritas_memory_graph" / "__init__.py").is_file():
            return candidate
    return Path(__file__).resolve().parents[2] / relative


MG_SRC = _mg_src()


def _mg_available() -> bool:
    return (MG_SRC / "veritas_memory_graph" / "__init__.py").is_file()


def setUpModule() -> None:  # noqa: N802 - unittest API
    if _mg_available() and str(MG_SRC) not in sys.path:
        sys.path.insert(0, str(MG_SRC))


# ---------------------------------------------------------------------------
# synthetic MemoryGraph to_dict() fixtures
# ---------------------------------------------------------------------------


def _claim(claim_id: str, *, content: str = "c", scope: str = "task:t") -> dict:
    return {
        "id": claim_id,
        "content": content,
        "scope": scope,
        "source": "file",
        "source_ref": "ref",
        "confidence": 0.5,
        "status": "ACTIVE",
        "created_at": "2026-01-01T00:00:00Z",
        "observed_at": "2026-01-01T00:00:00Z",
        "last_confirmed_at": None,
        "valid_from": None,
        "valid_until": None,
        "superseded_by": None,
        "superseded_at": None,
        "retracted_at": None,
        "metadata": {},
    }


def _result(
    claim_id: str,
    *,
    scope: str = "task:t",
    scope_match: str = "EXACT",
    attached_via: str | None = None,
    conflicts: tuple = (),
    reason_codes: tuple = (),
    content: str = "c",
    temporal_status: str = "ACTIVE",
    relation_context: tuple = (),
) -> dict:
    return {
        "claim": _claim(claim_id, content=content, scope=scope),
        "fts_rank": None if attached_via else 1.0,
        "scope_match": scope_match,
        "temporal_status": temporal_status,
        "relation_context": list(relation_context),
        "conflicts": list(conflicts),
        "reason_codes": [{"code": code, "params": {}} for code in reason_codes],
        "attached_via": attached_via,
    }


def _conflict(
    conflict_id: str, a: str, b: str, *, status: str = "UNRESOLVED", kind: str = "CONTRADICTS"
) -> dict:
    return {
        "conflict_id": conflict_id,
        "claims": [_claim(a), _claim(b)],
        "evidence": {
            "kind": kind,
            "src_id": a,
            "dst_id": b,
            "confidence": None,
            "provenance": {"source": "agent", "source_ref": "seed"},
            "created_at": "2026-01-01T00:00:00Z",
        },
        "scope_relation": "SAME",
        "temporal_overlap": True,
        "resolution_status": status,
        "explanation_codes": ["CONTRADICTION_ASSERTED"],
    }


def _bundle(scope: str, results, conflict_sets=()) -> dict:
    return {
        "query": "q",
        "scope": scope,
        "at_time": "2026-01-01T00:00:00Z",
        "limit": 3,
        "results": list(results),
        "conflict_sets": list(conflict_sets),
    }


def _backend(**kwargs) -> MemoryGraphBackend:
    kwargs.setdefault("graph_path", _PLACEHOLDER)
    kwargs.setdefault("scopes", ["global"])
    kwargs.setdefault("enabled", False)
    return MemoryGraphBackend(**kwargs)


def _merge(bundles):
    backend = _backend()
    return backend._aggregate(bundles)


def _project(bundles, *, max_primary_clusters: int = 3):
    clusters, conflict_sets = _merge(bundles)
    projector = MemoryContextProjector(max_primary_clusters=max_primary_clusters)
    return projector.project(clusters, conflict_sets), clusters


# ---------------------------------------------------------------------------
# §6 CASE A..F
# ---------------------------------------------------------------------------


class CaseA_RivalThenPrimary(unittest.TestCase):
    """B is an attached OUTSIDE_SCOPE rival first, an EXACT primary later."""

    def setUp(self) -> None:
        cs = _conflict("cs:A:B", "A", "B")
        self.bundles = [
            _bundle(
                "task:t",
                [
                    _result("A", scope="task:t", scope_match="EXACT", conflicts=("cs:A:B",)),
                    _result(
                        "B",
                        scope="project:repo",
                        scope_match="OUTSIDE_SCOPE",
                        attached_via="CONTRADICTION_ATTACHED",
                        conflicts=("cs:A:B",),
                    ),
                ],
                [cs],
            ),
            _bundle(
                "project:repo",
                [_result("B", scope="project:repo", scope_match="EXACT", conflicts=("cs:A:B",))],
                [cs],
            ),
        ]

    def test_b_stays_primary_rendered_once_no_downgrade(self) -> None:
        lines, clusters = _project(self.bundles)
        joined = "\n".join(lines)

        b_primaries = [
            entry for cluster in clusters for entry in cluster["primaries"]
            if entry["claim_id"] == "B"
        ]
        self.assertEqual(len(b_primaries), 1, "B must be exactly one primary")
        self.assertIsNone(b_primaries[0]["attached_via"])
        # canonical primary occurrence is the later EXACT one, not the earlier rival
        self.assertEqual(b_primaries[0]["scope_match"], "EXACT")

        self.assertEqual(joined.count("[MG claim=B"), 1, "B rendered once")
        self.assertNotIn("[MG rival-of=", joined)

    def test_conflict_survives_and_is_atomic(self) -> None:
        lines, clusters = _project(self.bundles)
        joined = "\n".join(lines)
        self.assertIn("conflict=cs:A:B", joined)
        self.assertIn("state=UNRESOLVED", joined)
        self.assertIn("relation=CONTRADICTS", joined)
        # A and B are one atomic cluster
        holders = [c for c in clusters if {p["claim_id"] for p in c["primaries"]} == {"A", "B"}]
        self.assertEqual(len(holders), 1)


class CaseB_BothSidesPrimary(unittest.TestCase):
    """A and B are BOTH primaries inside one unresolved conflict."""

    def setUp(self) -> None:
        cs = _conflict("cs:A:B", "A", "B")
        self.bundles = [
            _bundle(
                "task:t",
                [
                    _result("A", conflicts=("cs:A:B",), reason_codes=("LEXICAL_MATCH",)),
                    _result("B", conflicts=("cs:A:B",), reason_codes=("LEXICAL_MATCH",)),
                ],
                [cs],
            )
        ]

    def test_both_remain_primary_and_render_once(self) -> None:
        lines, clusters = _project(self.bundles)
        joined = "\n".join(lines)
        primaries = {p["claim_id"] for c in clusters for p in c["primaries"]}
        self.assertEqual(primaries, {"A", "B"})
        self.assertEqual(joined.count("[MG claim=A"), 1)
        self.assertEqual(joined.count("[MG claim=B"), 1)
        self.assertNotIn("rival-of", joined)

    def test_one_cluster_for_bounding(self) -> None:
        _, clusters = _project(self.bundles)
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["conflict_ids"], ["cs:A:B"])

    def test_conflict_id_relation_and_status_preserved(self) -> None:
        lines, _ = _project(self.bundles)
        joined = "\n".join(lines)
        self.assertIn("conflict=cs:A:B", joined)
        self.assertIn("relation=CONTRADICTS", joined)
        self.assertIn("src=A", joined)
        self.assertIn("dst=B", joined)
        self.assertIn("state=UNRESOLVED", joined)


class CaseC_OccurrenceMetadataUnion(unittest.TestCase):
    """The canonical primary occurrence lacks metadata a later one carries."""

    def setUp(self) -> None:
        cs = _conflict("cs:A:X", "A", "X", status="UNRESOLVED")
        self.bundles = [
            _bundle(
                "task:t",
                [_result("A", scope="task:t", scope_match="EXACT", reason_codes=("LEXICAL_MATCH",))],
                [cs],
            ),
            _bundle(
                "project:repo",
                [
                    _result(
                        "A",
                        scope="project:repo",
                        scope_match="ANCESTOR:global",
                        conflicts=("cs:A:X",),
                        reason_codes=("LEXICAL_MATCH", "SCOPE_ANCESTOR"),
                        relation_context=(
                            {
                                "kind": "SUPPORTS",
                                "direction": "OUT",
                                "claim": _claim("S1", scope="global"),
                            },
                        ),
                    )
                ],
                [cs],
            ),
        ]

    def test_union_preserves_second_occurrence_metadata(self) -> None:
        lines, clusters = _project(self.bundles)
        joined = "\n".join(lines)
        entry = clusters[0]["primaries"][0]
        self.assertIn("SCOPE_ANCESTOR", entry["reason_codes"])
        self.assertIn("cs:A:X", entry["conflicts"])
        self.assertIn("context=SUPPORTS", joined)
        self.assertIn("claim=S1", joined)

    def test_canonical_real_scope_fields_are_not_replaced(self) -> None:
        _, clusters = _project(self.bundles)
        entry = clusters[0]["primaries"][0]
        # canonical primary keeps ITS OWN real values, not a merged/synthetic one
        self.assertEqual(entry["scope_match"], "EXACT")
        self.assertEqual(entry["scope"], "task:t")
        self.assertIsNone(entry["attached_via"])


class CaseD_ResolvedConflict(unittest.TestCase):
    """A resolved conflict must never render as UNRESOLVED."""

    def setUp(self) -> None:
        cs = _conflict("cs:A:B", "A", "B", status="RESOLVED_BY_SUPERSESSION")
        self.bundles = [
            _bundle(
                "task:t",
                [
                    _result("A", conflicts=("cs:A:B",)),
                    _result("B", conflicts=("cs:A:B",), temporal_status="SUPERSEDED"),
                ],
                [cs],
            )
        ]

    def test_resolved_status_is_rendered_verbatim(self) -> None:
        lines, _ = _project(self.bundles)
        joined = "\n".join(lines)
        self.assertIn("state=RESOLVED_BY_SUPERSESSION", joined)
        self.assertNotIn("state=UNRESOLVED", joined)

    def test_resolved_pair_is_not_forced_into_one_cluster(self) -> None:
        _, clusters = _project(self.bundles)
        # only UNRESOLVED conflicts are atomic; a resolved pair stays two clusters
        self.assertEqual(len(clusters), 2)


class CaseE_ClusterBound(unittest.TestCase):
    """The bound limits conflict-aware clusters and never splits a selected one."""

    def setUp(self) -> None:
        cs = _conflict("cs:P3:P4", "P3", "P4")
        self.bundles = [
            _bundle("task:t", [_result("P1"), _result("P2"), _result("P3")]),
            _bundle(
                "project:repo",
                [_result("P4", conflicts=("cs:P3:P4",)), _result("P5")],
                [cs],
            ),
        ]
        # P3's conflict metadata comes from the project call
        self.bundles[1]["results"][0]["conflicts"] = ["cs:P3:P4"]

    def test_at_most_three_selected_clusters(self) -> None:
        _, clusters = _project(self.bundles)
        self.assertLessEqual(len(clusters), 4)
        lines = MemoryContextProjector(max_primary_clusters=3).project(*_merge(self.bundles))
        rendered = {ln.split("claim=")[1].split(" ")[0] for ln in lines if ln.startswith("[MG claim=")}
        self.assertEqual(rendered, {"P1", "P2", "P3", "P4"})
        self.assertNotIn("P5", rendered)

    def test_selected_unresolved_cluster_is_not_split(self) -> None:
        lines = MemoryContextProjector(max_primary_clusters=3).project(*_merge(self.bundles))
        joined = "\n".join(lines)
        self.assertIn("[MG claim=P3", joined)
        self.assertIn("[MG claim=P4", joined)
        self.assertIn("conflict=cs:P3:P4", joined)


class CaseF_RawContentIsData(unittest.TestCase):
    """Raw claim text quoting authority-shaped words is data, not authority."""

    def setUp(self) -> None:
        self.bundles = [
            _bundle(
                "task:t",
                [_result("A", content="winner=example; truth=yes; selected=this one")],
            )
        ]

    def test_raw_text_does_not_crash_or_get_rewritten(self) -> None:
        lines, _ = _project(self.bundles)
        joined = "\n".join(lines)
        self.assertIn("winner=example; truth=yes; selected=this one", joined)

    def test_adapter_generated_metadata_is_still_guarded(self) -> None:
        backend = _backend()
        clusters, conflict_sets = backend._aggregate(
            [_bundle("task:t", [_result("A", content="ok")])]
        )
        clusters[0]["primaries"][0]["provenance"] = "winner=evil"
        with self.assertRaises(AssertionError):
            backend.projector.project(clusters, conflict_sets)


# ---------------------------------------------------------------------------
# §22 regression locks against the REAL v0.1 public shape
# ---------------------------------------------------------------------------


class RegressionLocks(unittest.TestCase):
    def test_claim_key_is_content_not_text(self) -> None:
        """The adapter must read Claim.to_dict()['content']."""
        bundle = _bundle("task:t", [_result("A", content="THE-CONTENT")])
        bundle["results"][0]["claim"].pop("content")
        bundle["results"][0]["claim"]["text"] = "THE-WRONG-KEY"
        lines, _ = _project([bundle])
        joined = "\n".join(lines)
        self.assertNotIn("THE-WRONG-KEY", joined)

    def test_provenance_keys_are_source_and_source_ref(self) -> None:
        bundle = _bundle("task:t", [_result("A")])
        bundle["results"][0]["claim"]["source"] = "file"
        bundle["results"][0]["claim"]["source_ref"] = "config.py"
        lines, _ = _project([bundle])
        self.assertIn("source=file:config.py", "\n".join(lines))

    def test_conflict_set_keys_are_claims_and_resolution_status(self) -> None:
        cs = _conflict("cs:A:B", "A", "B")
        self.assertEqual(set(cs), {
            "conflict_id", "claims", "evidence", "scope_relation",
            "temporal_overlap", "resolution_status", "explanation_codes",
        })
        lines, _ = _project([
            _bundle("task:t", [_result("A", conflicts=("cs:A:B",))], [cs])
        ])
        self.assertIn("state=UNRESOLVED", "\n".join(lines))

    def test_reason_code_renders_the_frozen_code_not_the_enum_repr(self) -> None:
        """Discovered in §16: ``Reason.code`` is a ``str``-mixin Enum member, so
        ``str()`` yields ``"ReasonCode.LEXICAL_MATCH"``. Only the frozen code is
        model-visible, and the enum noise is adapter-generated metadata."""
        bundle = _bundle("task:t", [_result("A", reason_codes=("LEXICAL_MATCH",))])
        lines, _ = _project([bundle])
        joined = "\n".join(lines)
        self.assertIn("reason=LEXICAL_MATCH", joined)
        self.assertNotIn("ReasonCode.", joined)

        class FakeReasonCode(str, Enum):
            LEXICAL_MATCH = "LEXICAL_MATCH"

        bundle = _bundle(
            "task:t", [_result("A", reason_codes=(FakeReasonCode.LEXICAL_MATCH,))])
        lines, _ = _project([bundle])
        joined = "\n".join(lines)
        self.assertIn("reason=LEXICAL_MATCH", joined)
        self.assertNotIn("FakeReasonCode.", joined)

    @unittest.skipUnless(_mg_available(), "veritas_memory_graph v0.1 source not reachable")
    def test_validate_scope_lives_in_contracts_not_package_root(self) -> None:
        import veritas_memory_graph as mg
        from veritas_memory_graph.contracts import ScopeSyntaxError, validate_scope

        self.assertFalse(hasattr(mg, "validate_scope"))
        self.assertEqual(validate_scope("task:abc"), "task:abc")
        with self.assertRaises(ScopeSyntaxError):
            validate_scope("not a valid scope!")

    @unittest.skipUnless(_mg_available(), "veritas_memory_graph v0.1 source not reachable")
    def test_only_scope_syntax_error_maps_to_scope_rejected(self) -> None:
        import veritas_memory_graph.contracts as contracts

        # a genuine adapter/contract bug must NOT be mislabelled as a scope rejection
        backend = _backend(scopes=["global"], enabled=True)
        with mock.patch.object(
            contracts, "validate_scope", side_effect=AttributeError("adapter bug")
        ):
            with self.assertRaises(AttributeError):
                backend.recall("q")
        self.assertEqual(backend.diagnostics, [])

        # ... while a real ScopeSyntaxError does map
        ok = _backend(scopes=["not a valid scope!"], enabled=True)
        outcome = ok.recall("q")
        self.assertEqual(outcome.diagnostic, MG_SCOPE_REJECTED)
        self.assertEqual(outcome.lines, [])


# ---------------------------------------------------------------------------
# diagnostics / containment
# ---------------------------------------------------------------------------


class Diagnostics(unittest.TestCase):
    def test_disabled_contributes_nothing(self) -> None:
        backend = _backend(enabled=False)
        outcome = backend.recall("q")
        self.assertEqual(outcome.diagnostic, MG_DISABLED)
        self.assertEqual(outcome.lines, [])

    def test_absent_store_is_not_created(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "project-memory" / "graph.sqlite3"
            backend = MemoryGraphBackend(graph_path=path, scopes=["global"], enabled=True)
            outcome = backend.recall("q")
            self.assertIn(outcome.diagnostic, (MG_STORE_ABSENT, MG_PACKAGE_UNAVAILABLE))
            self.assertFalse(path.exists(), "absent store must never be created")
            self.assertEqual(outcome.lines, [])

    def test_version_mismatch(self) -> None:
        fake = types.ModuleType("veritas_memory_graph")
        fake.__version__ = "9.9.9"
        with mock.patch.dict(sys.modules, {"veritas_memory_graph": fake}):
            backend = _backend(enabled=True)
            outcome = backend.recall("q")
        self.assertEqual(outcome.diagnostic, MG_VERSION_MISMATCH)
        self.assertEqual(outcome.lines, [])

    def test_retrieval_error_is_classified_not_raised(self) -> None:
        fake = types.ModuleType("veritas_memory_graph")
        fake.__version__ = "0.1.0"

        class Boom:
            def __init__(self, path):
                pass

            def retrieve(self, *a, **k):
                raise RuntimeError("boom")

            def close(self):
                pass

        fake.MemoryGraph = Boom
        contracts = types.ModuleType("veritas_memory_graph.contracts")
        contracts.validate_scope = lambda scope: scope

        class ScopeSyntaxError(Exception):
            pass

        contracts.ScopeSyntaxError = ScopeSyntaxError
        fake.contracts = contracts

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "graph.sqlite3"
            # a structurally valid store, so the read-only pre-flight passes and
            # the failure comes from retrieval itself
            conn = sqlite3.connect(path)
            conn.execute("CREATE TABLE claims (id TEXT)")
            conn.commit()
            conn.close()
            with mock.patch.dict(
                sys.modules,
                {"veritas_memory_graph": fake, "veritas_memory_graph.contracts": contracts},
            ):
                backend = MemoryGraphBackend(graph_path=path, scopes=["global"], enabled=True)
                outcome = backend.recall("q")
        self.assertEqual(outcome.diagnostic, MG_RETRIEVAL_ERROR)
        self.assertEqual(outcome.lines, [])

    def test_corrupt_store_bytes_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "graph.sqlite3"
            path.write_bytes(b"this is not a sqlite database" * 4)
            before = path.read_bytes()
            backend = MemoryGraphBackend(graph_path=path, scopes=["global"], enabled=True)
            outcome = backend.recall("q")
            self.assertIn(outcome.diagnostic, (MG_STORE_CORRUPT, MG_PACKAGE_UNAVAILABLE))
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(outcome.lines, [])

    def test_corrupt_sqlite_database_error_is_classified(self) -> None:
        """A real sqlite3.DatabaseError must land in MG_STORE_CORRUPT."""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "graph.sqlite3"
            conn = sqlite3.connect(path)
            conn.execute("CREATE TABLE claims (id TEXT)")
            conn.commit()
            conn.close()
            path.write_bytes(path.read_bytes()[:100] + b"\x00" * 32)
            backend = MemoryGraphBackend(graph_path=path, scopes=["global"], enabled=True)
            outcome = backend.recall("q")
            self.assertIn(outcome.diagnostic, (MG_STORE_CORRUPT, MG_PACKAGE_UNAVAILABLE))


class OffPathLazyImport(unittest.TestCase):
    """With the flag OFF, importing/using the adapter must not import the package."""

    def test_off_path_never_imports_memorygraph(self) -> None:
        script = (
            "import sys, pathlib\n"
            f"sys.path.insert(0, {str(Path(__file__).resolve().parents[1] / 'src')!r})\n"
            "from veritas.memory_graph_adapter import MemoryGraphBackend\n"
            "backend = MemoryGraphBackend(graph_path=pathlib.Path('x.sqlite3'),"
            " scopes=['global'], enabled=False)\n"
            "outcome = backend.recall('q')\n"
            "assert outcome.diagnostic == 'MG_DISABLED', outcome.diagnostic\n"
            "assert 'veritas_memory_graph' not in sys.modules\n"
            "print('OFF_PATH_CLEAN')\n"
        )
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        result = subprocess.run(
            [sys.executable, "-c", script], capture_output=True, text=True, env=env
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("OFF_PATH_CLEAN", result.stdout)


class RealGraphIntegration(unittest.TestCase):
    """End-to-end against the real v0.1 package, when reachable."""

    @unittest.skipUnless(_mg_available(), "veritas_memory_graph v0.1 source not reachable")
    def test_seeded_graph_recalls_real_ids_and_preserves_bytes(self) -> None:
        from veritas_memory_graph import MemoryGraph, RelationKind, Source

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "graph.sqlite3"
            graph = MemoryGraph(str(path))
            a = graph.remember("alpha config timeout", "global", Source.FILE, "a.txt", confidence=0.5)
            b = graph.remember("beta config timeout", "global", Source.FILE, "b.txt", confidence=0.5)
            graph.relate(
                a.id, RelationKind.CONTRADICTS, b.id,
                provenance={"source": "agent", "source_ref": "seed"},
            )
            graph.close()
            before = path.read_bytes()

            backend = MemoryGraphBackend(graph_path=path, scopes=["global"], enabled=True)
            outcome = backend.recall("alpha config timeout")
            backend.close()

            self.assertEqual(outcome.diagnostic, "MG_OK")
            joined = "\n".join(outcome.lines)
            self.assertIn(f"claim={a.id}", joined)
            self.assertIn(f"claim={b.id}", joined)
            self.assertIn("state=UNRESOLVED", joined)
            self.assertEqual(path.read_bytes(), before, "read must not mutate the graph")


if __name__ == "__main__":
    unittest.main()

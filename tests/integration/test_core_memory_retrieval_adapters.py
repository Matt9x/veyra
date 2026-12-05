"""Integration tests: Core <-> MemoryGraph & RetrievalPolicy optional adapters."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

import veritas_memory_graph as mg
import veritas_retrieval_policy as rp
from veritas.memory_graph_adapter import (
    MG_DISABLED,
    MG_OK,
    MemoryGraphBackend,
    feature_enabled,
)
from veritas.retrieval_policy_adapter import (
    MG_X1_OK,
    RetrievalPolicyRoutingBackend,
    x1_enabled,
)


def _seed_conflicting_graph(db_path: Path) -> None:
    with mg.MemoryGraph(str(db_path), clock=lambda: "2026-12-05T00:00:00Z") as graph:
        c1 = graph.remember(
            "Build verification tests passed locally",
            scope="repo",
            source=mg.Source.TOOL,
            source_ref="tests/unit.py",
        )
        c2 = graph.remember(
            "Build verification tests failed under timeout",
            scope="repo",
            source=mg.Source.TOOL,
            source_ref="tests/fault.py",
        )
        graph.relate(
            c1.id,
            mg.RelationKind.CONTRADICTS,
            c2.id,
            provenance=mg.Provenance(source=mg.Source.TOOL, source_ref="integration"),
        )


def test_optional_adapter_feature_flags_default_off() -> None:
    assert feature_enabled({}) is False
    assert x1_enabled({}) is False
    assert isinstance(mg.MEMORY_HAS_NO_TRUTH_AUTHORITY, str)
    assert "never decide which claim is true" in mg.MEMORY_HAS_NO_TRUTH_AUTHORITY
    assert rp.RETRIEVAL_HAS_NO_TRUTH_OR_AUTHORITY is True


def test_memory_graph_and_retrieval_routing_preserve_conflicts_readonly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "graph.sqlite3"
    _seed_conflicting_graph(db_path)
    before_sha = hashlib.sha256(db_path.read_bytes()).hexdigest()

    disabled = MemoryGraphBackend(graph_path=db_path, scopes=["repo"], enabled=False)
    disabled_out = disabled.recall("tests")
    assert disabled_out.diagnostic == MG_DISABLED
    assert disabled_out.lines == []

    mg_backend = MemoryGraphBackend(graph_path=db_path, scopes=["repo"], enabled=True)
    mg_out = mg_backend.recall("tests")
    assert mg_out.diagnostic == MG_OK
    joined = "\n".join(mg_out.lines)
    assert "passed locally" in joined
    assert "failed under timeout" in joined
    for forbidden in ("winner=", "truth=", "authoritative="):
        assert forbidden not in joined

    monkeypatch.setenv("VERITAS_RETRIEVAL_POLICY_X1", "1")
    routed_backend = RetrievalPolicyRoutingBackend(mg_backend)
    routed_out = routed_backend.recall("tests")
    assert routed_out.diagnostic == MG_X1_OK
    routed_joined = "\n".join(routed_out.lines)
    assert "passed locally" in routed_joined
    assert "failed under timeout" in routed_joined

    after_sha = hashlib.sha256(db_path.read_bytes()).hexdigest()
    assert after_sha == before_sha

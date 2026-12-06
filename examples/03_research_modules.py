"""Example 03: Standalone Research Mechanisms & Explicit Authority Boundaries.

Demonstrates all five standalone research modules with zero LLM calls:
1. Veyra Memory Graph: explicit CONTRADICTS preserves both claims without winner.
2. Veyra Retrieval Policy: RETRIEVAL_HAS_NO_TRUTH_OR_AUTHORITY bounded selection.
3. Veyra SkillForge: proposer cannot promote its own skill (COMMIT_UNAUTHORIZED).
4. Veyra ToolBridge: canonical ToolDescriptor -> CapabilityRegistry -> RegistrySnapshot digest.
5. Veyra Model Cache: dict-order-invariant canonical request digest.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import toolbridge.domain as tb_dom
import toolbridge.registry as tb_reg
import toolbridge.snapshot as tb_snap
import veritas_memory_graph as mg
import veritas_retrieval_policy as rp
import veritas_skillforge.cli as sf_cli
import zonghe_model_cache as mc


def demo_memory_and_retrieval() -> None:
    with mg.MemoryGraph(":memory:", clock=lambda: "2026-12-05T00:00:00Z") as graph:
        c1 = graph.remember("Tests passed with cache", scope="repo", source=mg.Source.TOOL, source_ref="run-a")
        c2 = graph.remember("Tests failed cleanly", scope="repo", source=mg.Source.TOOL, source_ref="run-b")
        graph.relate(
            c1.id,
            mg.RelationKind.CONTRADICTS,
            c2.id,
            provenance=mg.Provenance(source=mg.Source.TOOL, source_ref="ex03"),
        )
        conflicts = graph.conflicts(active_only=True)
        assert len(conflicts) == 1
        assert graph.get_claim(c1.id) is not None and graph.get_claim(c2.id) is not None
        print(f"[Veyra Memory Graph] preserved {len(conflicts)} conflict set with both claims active")

    budget = rp.Budget(max_items=2, max_total_chars=1000, max_rounds=1)
    need = rp.EvidenceNeed(
        need_id="need-1",
        kind=rp.NeedKind.FACT,
        description="test result",
        query_terms=("tests", "passed"),
        scope=rp.Scope(project="veyra", path_prefixes=["src"]),
        priority=rp.NeedPriority.P0,
        status=rp.NeedStatus.OPEN,
        created_at=1,
    )
    cand = rp.candidate_from_fixture(
        {
            "candidate_id": "cand-1",
            "source_ref": "src/example.py",
            "source_type": sorted(rp.KIND_DEFAULT_SOURCE_TYPES[rp.NeedKind.FACT])[0],
            "content": "Tests passed after repair",
            "scope": {"project": "veyra", "path_prefixes": ["src"]},
        }
    )
    candidates = rp.InMemoryProvider([cand]).search(
        "tests passed", rp.ScopeFilters(scope=rp.Scope(project="veyra", path_prefixes=["src"])), 5, 1
    )
    req = rp.RetrievalRequest(
        request_id="ex03-req",
        query="tests passed",
        current_goal="verify status",
        evidence_needs=[need],
        evidence_state=rp.EvidenceState(budget=budget, needs=[need]),
        scope=rp.Scope(project="veyra", path_prefixes=["src"]),
        budget=budget,
        query_time=1,
    )
    bundle = rp.retrieve(req, candidates)
    assert rp.RETRIEVAL_HAS_NO_TRUTH_OR_AUTHORITY is True
    assert len(bundle.selected_items) == 1
    print(f"[Veyra Retrieval Policy] selected={len(bundle.selected_items)} authority=False")


def demo_skillforge() -> None:
    with tempfile.TemporaryDirectory(prefix="veyra-ex03-sf-") as tmp_str:
        rc = sf_cli.main(["smoke", "--store", str(Path(tmp_str) / "sf.db")])
        assert rc == 0
        print("[Veyra SkillForge] smoke passed: proposer self-commit refused with COMMIT_UNAUTHORIZED")


def demo_toolbridge() -> None:
    desc = tb_dom.ToolDescriptor(
        tool_id=tb_dom.build_tool_id(tb_dom.SourceType.NATIVE, "veyra", "read_file"),
        canonical_name="read_file",
        source=tb_dom.ToolSource(source_type=tb_dom.SourceType.NATIVE, source_id="veyra"),
        capabilities=(
            tb_dom.CapabilityBinding(
                capability="fs.read",
                binding_origin=tb_dom.BindingOrigin.OPERATOR_MAP,
                evidence="ex03",
            ),
        ),
    )
    reg = tb_reg.CapabilityRegistry([desc])
    src_records = tuple(
        tb_snap.SnapshotSourceEvidence(
            source_type=rec.source_type,
            source_id=rec.source_id,
        )
        for rec in reg.source_status()
    )
    snap = tb_snap.build_snapshot(
        reg,
        context=tb_snap.SnapshotBuildContext(sources=src_records),
    )
    digest = tb_snap.compute_snapshot_digest(snap.to_payload())
    assert digest.startswith("sha256:")
    print(f"[Veyra ToolBridge] tools={len(reg.all_tools())} snapshot_digest={digest[:24]}...")


def demo_model_cache() -> None:
    ns = mc.workspace_namespace("veyra-ex03")
    body_a = {
        "model": "synthetic-model",
        "messages": [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "check invariance"},
        ],
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "read_file",
                    "description": "Read",
                    "parameters": {
                        "type": "object",
                        "properties": {"path": {"type": "string"}},
                        "required": ["path"],
                    },
                },
            }
        ],
        "tool_choice": "auto",
        "stream": False,
    }
    body_b = {
        "stream": False,
        "tool_choice": "auto",
        "tools": body_a["tools"],
        "messages": body_a["messages"],
        "model": "synthetic-model",
    }
    id_a = mc.derive_identity(
        mc.canonical_request_from_runtime_body(body_a, workspace_namespace=ns, provider_id="syn")
    )
    id_b = mc.derive_identity(
        mc.canonical_request_from_runtime_body(body_b, workspace_namespace=ns, provider_id="syn")
    )
    assert id_a.request_digest == id_b.request_digest
    print(f"[Veyra Model Cache] canonical_digest={id_a.request_digest[:16]}... (key-order invariant)")


def main() -> int:
    demo_memory_and_retrieval()
    demo_skillforge()
    demo_toolbridge()
    demo_model_cache()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

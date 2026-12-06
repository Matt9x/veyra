"""Package inventory and offline self-checks for the Veyra research monorepo."""

from __future__ import annotations

import hashlib
import importlib
import importlib.metadata
import importlib.util
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from veyra.paths import (
    find_repo_root,
    resolve_benchmark_root,
    resolve_core_root,
    resolve_runtime_root,
)

EXPECTED_ABI_V05_SCHEMA_DIGEST = (
    "b047d21f147ac00132e2b8b42a97b5d236ca95c45649626d6063aa6fb6f42756"
)


@dataclass(frozen=True)
class PackageSpec:
    distribution: str
    display_name: str
    import_name: str
    maturity: str
    role: str


PACKAGE_SPECS: tuple[PackageSpec, ...] = (
    PackageSpec(
        distribution="veyra-harness",
        display_name="Veyra",
        import_name="veyra",
        maturity="Research Harness Facade (v0.1rc)",
        role="Unified CLI, wheel-safe path resolver, offline doctor & flagship study",
    ),
    PackageSpec(
        distribution="veyra-core",
        display_name="Veyra Core",
        import_name="veritas",
        maturity="Integrated Headless Kernel (ZR-ABI/0.5)",
        role="Authority separation, RunState gate, RuleVerifier & evidence admission",
    ),
    PackageSpec(
        distribution="veyra-runtime",
        display_name="Veyra Runtime",
        import_name="zonghe_runtime",
        maturity="Integrated Headless Runtime (ZR-ABI/0.5)",
        role="Execution loop, durability journal, scheduling & Core host client",
    ),
    PackageSpec(
        distribution="veyra-bench",
        display_name="VeyraBench",
        import_name="veritasbench",
        maturity="Evaluation Harness (v0.1)",
        role="Deterministic fault injection, preregistration & independent workspace oracle",
    ),
    PackageSpec(
        distribution="veyra-memory-graph",
        display_name="Veyra Memory Graph",
        import_name="veritas_memory_graph",
        maturity="Standalone Frozen Mechanism (v0.1)",
        role="Temporal claim lineage & explicit conflict edges (SQLite + FTS5)",
    ),
    PackageSpec(
        distribution="veyra-retrieval-policy",
        display_name="Veyra Retrieval Policy",
        import_name="veritas_retrieval_policy",
        maturity="Standalone Frozen Mechanism (v0.1)",
        role="Evidence-aware retrieval selection & budget stopping policy",
    ),
    PackageSpec(
        distribution="veyra-skillforge",
        display_name="Veyra SkillForge",
        import_name="veritas_skillforge",
        maturity="Standalone Frozen Mechanism (v0.1)",
        role="Propose/validate/promote separation for procedural skills",
    ),
    PackageSpec(
        distribution="veyra-toolbridge",
        display_name="Veyra ToolBridge",
        import_name="toolbridge",
        maturity="Standalone Frozen Mechanism (v0.1)",
        role="Capability normalization, probing & canonical RegistrySnapshot export",
    ),
    PackageSpec(
        distribution="veyra-model-cache",
        display_name="Veyra Model Cache",
        import_name="zonghe_model_cache",
        maturity="Standalone Frozen Mechanism (v0.1)",
        role="Exact request identity, CAS storage & in-process single-flight",
    ),
)


def _install_mode(dist: importlib.metadata.Distribution, origin: str | None) -> str:
    try:
        direct_url = dist.read_text("direct_url.json")
    except Exception:
        direct_url = None
    if direct_url:
        try:
            payload = json.loads(direct_url)
            if payload.get("dir_info", {}).get("editable"):
                return "editable"
            if payload.get("url"):
                return "wheel"
        except json.JSONDecodeError:
            pass
    if origin and "site-packages" in origin.replace("\\", "/"):
        return "wheel"
    return "source"


def get_package_inventory() -> list[dict[str, Any]]:
    """Inspect all 9 Veyra packages via importlib.metadata and importlib.util."""
    inventory: list[dict[str, Any]] = []
    for spec in PACKAGE_SPECS:
        version: str | None = None
        mode = "missing"
        try:
            dist = importlib.metadata.distribution(spec.distribution)
            version = dist.version
        except importlib.metadata.PackageNotFoundError:
            dist = None

        mod_spec = importlib.util.find_spec(spec.import_name)
        origin = mod_spec.origin if mod_spec is not None else None
        if dist is not None:
            mode = _install_mode(dist, origin)
        elif origin is not None:
            mode = "unregistered"

        inventory.append(
            {
                "distribution": spec.distribution,
                "display_name": spec.display_name,
                "import_name": spec.import_name,
                "version": version,
                "install_mode": mode,
                "origin": origin,
                "maturity": spec.maturity,
                "role": spec.role,
            }
        )
    return inventory


def _check_abi_pin() -> dict[str, Any]:
    from veritas import zr_abi_v05 as core_abi
    from zonghe_runtime.runtime import real_core_client_v05 as rt_abi

    ok = (
        core_abi.PROTOCOL_VERSION == "ZR-ABI/0.5"
        and rt_abi.PROTOCOL == "ZR-ABI/0.5"
        and core_abi.SCHEMA_DIGEST == EXPECTED_ABI_V05_SCHEMA_DIGEST
        and rt_abi.SCHEMA_DIGEST == EXPECTED_ABI_V05_SCHEMA_DIGEST
    )
    return {
        "name": "abi_v05_digest_pin",
        "ok": ok,
        "detail": {
            "protocol": core_abi.PROTOCOL_VERSION,
            "core_schema_digest": core_abi.SCHEMA_DIGEST,
            "runtime_schema_digest": rt_abi.SCHEMA_DIGEST,
        },
    }


def _check_abi_subprocess_export(core_root: Path) -> dict[str, Any]:
    core_src = core_root / "src" if (core_root / "src" / "veritas" / "zr_abi_v05.py").is_file() else core_root
    env = os.environ.copy()
    env["PYTHONPATH"] = str(core_src)
    env["PYTHONUTF8"] = "1"
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "veritas.zr_abi_v05", "--export-schema"],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        return {
            "name": "abi_v05_subprocess_export",
            "ok": False,
            "detail": {"returncode": proc.returncode, "stderr": proc.stderr.strip()},
        }
    exported = json.loads(proc.stdout)
    computed = hashlib.sha256(
        json.dumps(
            {"operations": exported["operations"], "responses": exported["responses"]},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    ok = (
        exported.get("protocol") == "ZR-ABI/0.5"
        and exported.get("schema_digest") == EXPECTED_ABI_V05_SCHEMA_DIGEST
        and computed == EXPECTED_ABI_V05_SCHEMA_DIGEST
    )
    return {
        "name": "abi_v05_subprocess_export",
        "ok": ok,
        "detail": {
            "protocol": exported.get("protocol"),
            "schema_digest": exported.get("schema_digest"),
            "operations_count": len(exported.get("operations", {})),
        },
    }


def _check_core_finish_authority_gate() -> dict[str, Any]:
    from veritas.contracts import VerificationConclusion
    from veritas.state import Phase, RunState, StateTransitionError

    state = RunState(run_id="doctor-run", task_id="doctor-task")
    state.start()
    state.begin_verification()
    blocked_without_pass = False
    try:
        state.finish()
    except StateTransitionError:
        blocked_without_pass = True

    state.verification_status = VerificationConclusion.PASS
    state.finish()
    return {
        "name": "core_finish_authority_gate",
        "ok": blocked_without_pass and state.phase == Phase.DONE,
        "detail": {
            "blocked_without_pass": blocked_without_pass,
            "final_phase_after_pass": str(state.phase.value),
        },
    }


def _check_research_modules() -> dict[str, Any]:
    import veritas_memory_graph as mg
    import veritas_retrieval_policy as rp
    import veritas_skillforge as sf
    import veritasbench as vb
    import zonghe_model_cache as mc
    from toolbridge import registry as tb_reg
    from toolbridge import version as tb_ver

    # MemoryGraph: explicit CONTRADICTS retains both claims with no winner
    with mg.MemoryGraph(":memory:", clock=lambda: "2026-12-05T00:00:00Z") as graph:
        c1 = graph.remember("Build exited 0", scope="repo", source=mg.Source.TOOL, source_ref="t1")
        c2 = graph.remember("Build exited 1", scope="repo", source=mg.Source.TOOL, source_ref="t2")
        graph.relate(
            c1.id,
            mg.RelationKind.CONTRADICTS,
            c2.id,
            provenance=mg.Provenance(source=mg.Source.TOOL, source_ref="doctor"),
        )
        conflicts = graph.conflicts(active_only=True)
        mg_ok = bool(mg.MEMORY_HAS_NO_TRUTH_AUTHORITY) and len(conflicts) == 1

    # RetrievalPolicy: RETRIEVAL_HAS_NO_TRUTH_OR_AUTHORITY
    budget = rp.Budget(max_items=5, max_total_chars=2000, max_rounds=2)
    req = rp.RetrievalRequest(
        request_id="doctor-req",
        query="verify module",
        current_goal="doctor smoke",
        evidence_needs=[],
        evidence_state=rp.EvidenceState(budget=budget),
        scope=rp.Scope(project="veyra", path_prefixes=[]),
        budget=budget,
        query_time=1,
    )
    bundle = rp.retrieve(req, [])
    rp_ok = bool(rp.RETRIEVAL_HAS_NO_TRUTH_OR_AUTHORITY) and len(bundle.selected_items) == 0

    # SkillForge boundary check
    sf_ok = sf.ReasonCode.VALIDATION_PASS is not None and sf.ActorRole.PROPOSER_AGENT is not None

    # ToolBridge boundary check
    tb_registry = tb_reg.CapabilityRegistry()
    tb_ok = tb_ver.SNAPSHOT_SCHEMA_VERSION == "v0.1" and len(tb_registry.all_tools()) == 0

    # ModelCache exact request identity
    ns = mc.workspace_namespace("veyra-doctor")
    canonical_req = mc.canonical_request_from_runtime_body(
        {
            "model": "synthetic-doctor",
            "messages": [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": "ping"},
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
        },
        workspace_namespace=ns,
        provider_id="synthetic",
    )
    ident = mc.derive_identity(canonical_req)
    mc_ok = len(ident.request_digest) == 64

    # VeritasBench contracts check
    vb_ok = len(list(vb.FaultType)) == 4 and vb.IndependentScorer is not None

    return {
        "name": "research_modules_smoke",
        "ok": mg_ok and rp_ok and sf_ok and tb_ok and mc_ok and vb_ok,
        "detail": {
            "memory_graph": mg_ok,
            "retrieval_policy": rp_ok,
            "skillforge": sf_ok,
            "toolbridge": tb_ok,
            "model_cache": mc_ok,
            "benchmark": vb_ok,
        },
    }


def run_doctor() -> dict[str, Any]:
    """Run live offline checks across all Veyra subsystems."""
    inventory = get_package_inventory()
    repo_root = find_repo_root()
    core_root = resolve_core_root()
    runtime_root = resolve_runtime_root()
    benchmark_root = resolve_benchmark_root()

    pkg_ok = all(
        item["version"] is not None and item["origin"] is not None for item in inventory
    )
    checks: list[dict[str, Any]] = [
        {
            "name": "package_inventory",
            "ok": pkg_ok,
            "detail": {
                "installed_count": sum(1 for i in inventory if i["version"] is not None),
                "expected_count": len(PACKAGE_SPECS),
            },
        },
        _check_abi_pin(),
        _check_abi_subprocess_export(core_root),
        _check_core_finish_authority_gate(),
        _check_research_modules(),
    ]
    return {
        "ok": all(c["ok"] for c in checks),
        "paths": {
            "repo_root": str(repo_root) if repo_root else None,
            "core_root": str(core_root),
            "runtime_root": str(runtime_root),
            "benchmark_root": str(benchmark_root) if benchmark_root else None,
        },
        "checks": checks,
        "inventory": inventory,
    }

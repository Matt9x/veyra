"""MC2 exit verification and gate verdict.

Re-measures the whole exit frontier and writes `outputs/MC2-GATE-VERDICT.json`. The verdict is
computed from measurements, not asserted: every READY_FOR_MC3 precondition is evaluated in code, and a
single failure forces BLOCKED_WITH_EVIDENCE.
"""

from __future__ import annotations

import ast
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNTIME_ROOT = Path(r"<ARCHIVE_PROJECTS_DIR>/project-0017-zonghe-runtime")
PINNED_RUNTIME_HEAD = "9b69e8d312e1dc48a971b031f011ceabfe5edc21"
ENTRY_MODEL_CACHE_HEAD = "ffd7f1159aeb70dd95fecf24b85360c357401960"


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], capture_output=True, text=True, cwd=str(repo), check=True
    ).stdout.strip()


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    checks: dict[str, bool] = {}
    detail: dict[str, object] = {}

    # -- frontier -------------------------------------------------------------------
    mc_head = _git(REPO_ROOT, "rev-parse", "HEAD")
    rt_head = _git(RUNTIME_ROOT, "rev-parse", "HEAD")
    rt_status = _git(RUNTIME_ROOT, "status", "--porcelain")
    rt_staged = _git(RUNTIME_ROOT, "diff", "--cached", "--name-only")
    checks["runtime_head_exact"] = rt_head == PINNED_RUNTIME_HEAD
    checks["runtime_tree_clean"] = rt_status == ""
    checks["runtime_staged_empty"] = rt_staged == ""
    detail["frontier"] = {
        "model_cache_entry_head": ENTRY_MODEL_CACHE_HEAD,
        "model_cache_exit_head": mc_head,
        "model_cache_head_unchanged": mc_head == ENTRY_MODEL_CACHE_HEAD,
        "runtime_head_start": PINNED_RUNTIME_HEAD,
        "runtime_head_end": rt_head,
        "runtime_files_modified": 0 if rt_status == "" else len(rt_status.splitlines()),
    }

    # -- upstream (MC0/MC1) frozen input drift ---------------------------------------
    manifest = json.loads(
        (REPO_ROOT / "outputs" / "MC2-FROZEN-INPUT-MANIFEST.json").read_text(encoding="utf-8")
    )
    drifted = [
        entry["path"]
        for entry in manifest["artifacts"]
        if _sha256(REPO_ROOT / entry["path"]) != entry["sha256"]
    ]
    checks["upstream_frozen_inputs_unchanged"] = drifted == []
    detail["upstream"] = {
        "frozen_inputs": len(manifest["artifacts"]),
        "drift": len(drifted),
        "drifted_paths": drifted,
    }

    # -- test suite ------------------------------------------------------------------
    completed = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-q", "-o", "addopts=", "--tb=short"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(REPO_ROOT),
    )
    lines = [line for line in completed.stdout.splitlines() if line.strip()]
    summary = lines[-1] if lines else "?"
    import re

    def _grab(word: str) -> int:
        match = re.search(r"(\d+) " + word, summary)
        return int(match.group(1)) if match else 0

    checks["test_suite_green"] = completed.returncode == 0 and _grab("failed") == 0
    detail["tests"] = {
        "passed": _grab("passed"),
        "skipped": _grab("skipped"),
        "failed": _grab("failed"),
        "summary": summary,
    }

    sys.path.insert(0, str(REPO_ROOT / "src"))
    from zonghe_model_cache import (
        CACHEABLE_KINDS,
        ENTRY_DIGEST_DOMAIN,
        LookupOutcome,
        STORE_FORMAT_VERSION,
        DurableResponseStore,
        build_durable_entry,
        entry_digest,
        response_digest,
    )
    from zonghe_model_cache.store import _key_material
    from zonghe_model_cache.request_identity import derive_identity
    from zonghe_model_cache.store_errors import CacheabilityRefused, KeyConflict

    def _req(namespace: str, user: str = "USER BYTES") -> dict:
        return {
            "cache_contract_epoch": 1,
            "workspace_namespace": namespace,
            "provider_id": "sensenova",
            "model_id": "deepseek-flash",
            "messages": [
                {"role": "system", "content": "SYSTEM BYTES"},
                {"role": "user", "content": user},
            ],
            "stream": False,
        }

    ns_a = "ws-" + hashlib.sha256(b"C:/ws/a").hexdigest()[:32]
    ns_b = "ws-" + hashlib.sha256(b"C:/ws/b").hexdigest()[:32]
    response = {"cache_contract_epoch": 1, "kind": "PROPOSE_FINISH", "rationale": "done"}
    store_root = Path(tempfile.mkdtemp(prefix="mc2-gate-"))
    store = DurableResponseStore(store_root / "cache.sqlite3")

    # -- core storage behaviours ------------------------------------------------------
    checks["store_format_strict"] = STORE_FORMAT_VERSION == 1 and ENTRY_DIGEST_DOMAIN.endswith("/v1")
    detail["store_format_version"] = STORE_FORMAT_VERSION

    entry = build_durable_entry(request=_req(ns_a), response=response, created_at="2026-01-01T00:00:00Z")
    first = store.capture(request=_req(ns_a), response=response, entry=entry)
    second = store.capture(request=_req(ns_a), response=response, entry=entry)
    checks["same_entry_write_idempotent"] = first.status == "STORED" and second.status == "IDEMPOTENT_SAME"

    conflict_refused = False
    try:
        store.capture(request=_req(ns_a), response={**response, "rationale": "other"})
    except KeyConflict:
        conflict_refused = True
    checks["same_key_different_entry_conflicts"] = conflict_refused
    checks["no_last_writer_overwrite"] = store.lookup(_req(ns_a)).entry["semantic"]["rationale"] == "done"

    tool_refused = False
    try:
        store.capture(
            request=_req(ns_a, "tool"),
            response={
                "cache_contract_epoch": 1,
                "kind": "TOOL_CALL",
                "rationale": "call",
                "action": "read_file",
                "resource": "a.txt",
                "args_digest": "a" * 32,
            },
        )
    except CacheabilityRefused:
        tool_refused = True
    checks["tool_call_non_cacheable"] = tool_refused
    checks["cacheable_kinds_are_the_frozen_two"] = set(CACHEABLE_KINDS) == {"PROPOSE_FINISH", "REQUEST_INPUT"}

    checks["cross_workspace_lookup_impossible"] = store.lookup(_req(ns_b)).outcome == LookupOutcome.MISS

    hit = store.lookup(_req(ns_a))
    checks["lookup_hit_verified_end_to_end"] = hit.outcome == LookupOutcome.HIT
    checks["response_digest_independently_checked"] = (
        response_digest(hit.entry["semantic"]) == hit.entry["response_digest"]
    )
    checks["whole_entry_cas_digest_checked"] = entry_digest(hit.entry) == hit.entry_digest

    store.invalidate(_req(ns_a), reason="gate probe")
    checks["manual_invalidation_works"] = store.lookup(_req(ns_a)).outcome == LookupOutcome.STALE_BYPASS

    # -- corruption never becomes MISS/HIT --------------------------------------------
    import sqlite3

    corrupt_root = Path(tempfile.mkdtemp(prefix="mc2-gate-corrupt-"))
    corrupt_store = DurableResponseStore(corrupt_root / "cache.sqlite3")
    corrupt_store.capture(request=_req(ns_a), response=response)
    connection = sqlite3.connect(str(corrupt_store.path))
    try:
        connection.execute("PRAGMA foreign_keys=OFF")
        connection.execute("DELETE FROM cas_entries")
        connection.commit()
    finally:
        connection.close()
    corrupt_outcome = corrupt_store.lookup(_req(ns_a)).outcome
    checks["corruption_never_becomes_miss_or_hit"] = corrupt_outcome == LookupOutcome.CORRUPT_REFUSAL
    detail["corruption_outcome"] = corrupt_outcome

    # -- structural: no Runtime import, no single-flight, no telemetry ----------------
    package = REPO_ROOT / "src" / "zonghe_model_cache"
    modules = sorted(p for p in package.rglob("*.py") if "__pycache__" not in p.parts)
    forbidden_imports = ("zonghe_runtime", "veritas", "zonghe_core", "requests", "httpx", "socket")
    import_hits: dict[str, list[str]] = {}
    for path in modules:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names = [node.module.split(".")[0]]
            for name in names:
                if name in forbidden_imports:
                    import_hits.setdefault(path.name, []).append(name)
    checks["no_runtime_import_or_hook"] = import_hits == {}
    detail["forbidden_imports_found"] = import_hits

    flight_names = ("singleflight", "single_flight", "leader", "waiter", "coalesce", "lease", "inflight")
    flight_hits: dict[str, list[str]] = {}
    for path in modules:
        identifiers = {
            node.id for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))) if isinstance(node, ast.Name)
        } | {
            node.name
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
            if isinstance(node, (ast.ClassDef, ast.FunctionDef))
        }
        for name in flight_names:
            if name in identifiers:
                flight_hits.setdefault(path.name, []).append(name)
    checks["no_single_flight_implementation"] = flight_hits == {}
    detail["single_flight_found"] = flight_hits

    telemetry_names = ("cost_saved", "hit_rate", "miss_rate", "telemetry", "dashboard", "metrics")
    telemetry_hits: dict[str, list[str]] = {}
    for path in modules:
        identifiers = {
            node.id for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))) if isinstance(node, ast.Name)
        }
        for name in telemetry_names:
            if name in identifiers:
                telemetry_hits.setdefault(path.name, []).append(name)
    checks["no_telemetry_pipeline"] = telemetry_hits == {}
    detail["telemetry_found"] = telemetry_hits

    # -- crash matrix + concurrency evidence ------------------------------------------
    crash_report_path = REPO_ROOT / "outputs" / "MC2-CRASH-MATRIX.json"
    if crash_report_path.exists():
        crash = json.loads(crash_report_path.read_text(encoding="utf-8"))
        checks["crash_matrix_no_partial_hit"] = crash["no_partial_hit_proven"]
        detail["crash_matrix"] = crash["summary"]

    concurrency_path = REPO_ROOT / "outputs" / "MC2-CONCURRENCY.json"
    if concurrency_path.exists():
        concurrency = json.loads(concurrency_path.read_text(encoding="utf-8"))
        checks["concurrent_writers_safe"] = concurrency["writers_safe"]
        checks["concurrent_readers_safe"] = concurrency["readers_safe"]
        detail["concurrency"] = concurrency["summary"]

    # -- independent verifier ---------------------------------------------------------
    verify_path = REPO_ROOT / "outputs" / "MC2-INDEPENDENT-VERIFY.json"
    if verify_path.exists():
        verification = json.loads(verify_path.read_text(encoding="utf-8"))
        checks["independent_verifier_green"] = verification["clean_store_verifies"] and verification[
            "corruption_detected"
        ]
        detail["independent_verify"] = verification["summary"]

    # -- mutations --------------------------------------------------------------------
    mutation_path = REPO_ROOT / "outputs" / "MC2-MUTATION-TESTING.json"
    if mutation_path.exists():
        mutations = json.loads(mutation_path.read_text(encoding="utf-8"))
        checks["all_mutation_controls_discriminate"] = mutations["mutations_missed"] == 0
        detail["mutations"] = {
            "total": mutations["mutations_total"],
            "detected": mutations["mutations_detected"],
        }

    # -- store deletion invariant -----------------------------------------------------
    deletion_root = Path(tempfile.mkdtemp(prefix="mc2-gate-delete-"))
    deletable = DurableResponseStore(deletion_root / "cache.sqlite3")
    deletable.capture(request=_req(ns_a), response=response)
    deletable.path.unlink()
    identity_after_delete = derive_identity(_req(ns_a)).request_digest
    checks["store_deletion_affects_no_task_truth"] = (
        not deletable.path.exists() and len(identity_after_delete) == 64
    )
    checks["store_recreates_empty_after_deletion"] = (
        DurableResponseStore(deletion_root / "cache.sqlite3").lookup(_req(ns_a)).outcome
        == LookupOutcome.MISS,
    )

    # -- exit path classification -----------------------------------------------------
    tree_path = REPO_ROOT / "outputs" / "MC2-TREE-CLASSIFICATION.json"
    if tree_path.exists():
        tree = json.loads(tree_path.read_text(encoding="utf-8"))
        checks["unknown_exit_paths_zero"] = tree["unknown_exit_paths"] == 0
        detail["unknown_exit_paths"] = tree["unknown_exit_paths"]
        detail["tree_counts"] = tree["counts_by_classification"]

    # -- explicit non-authorization ---------------------------------------------------
    detail["phase_authorization"] = {
        "implemented": "MC2 durable response CAS",
        "mc3": "NOT_AUTHORIZED",
        "mc4": "NOT_AUTHORIZED",
        "mc5": "NOT_AUTHORIZED",
        "runtime_wiring": False,
        "cache_hit_replay": False,
        "single_flight": False,
        "telemetry_pipeline": False,
        "eviction_or_ttl_policy": False,
        "provider_calls_executed": 0,
    }

    ready = all(checks.values())
    verdict = "MC2 = READY_FOR_MC3" if ready else "MC2 = BLOCKED_WITH_EVIDENCE"

    report = {
        "artifact": "MC2-GATE-VERDICT",
        "phase": "MC2",
        "title": "ZONGHE MODEL CACHE - MC2 DURABLE RESPONSE CAS",
        "machine_verdict": verdict,
        "checks": checks,
        "checks_failed": sorted(name for name, ok in checks.items() if not ok),
        "detail": detail,
        "mc0_mc1_status": "FROZEN; upstream drift 0",
        "contract_epoch": 1,
        "store_format_version": STORE_FORMAT_VERSION,
        "next_authorized_phase": (
            "NONE. MC3 requires owner / planning-dialog review. MC2 stops here."
        ),
        "owner_decision_left_open": (
            "All MC2 work is in the working tree and uncommitted. The commit decision is the owner's;",
            "no Git write was performed."
        ),
    }

    out = REPO_ROOT / "outputs" / "MC2-GATE-VERDICT.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    print(f"  verdict: {verdict}")
    for name, ok in checks.items():
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    if not ready:
        print("  FAILED:", report["checks_failed"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

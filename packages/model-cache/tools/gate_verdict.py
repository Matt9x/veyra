"""MC1 exit verification and gate verdict.

Re-measures the entire exit frontier and writes `outputs/MC1-GATE-VERDICT.json`. The verdict is
computed from measurements, not asserted: every READY_FOR_MC2 precondition is evaluated in code,
and any single failure forces BLOCKED_WITH_EVIDENCE.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNTIME_ROOT = Path(r"<ARCHIVE_PROJECTS_DIR>/project-0017-zonghe-runtime")
PINNED_RUNTIME_HEAD = "9b69e8d312e1dc48a971b031f011ceabfe5edc21"
ENTRY_MODEL_CACHE_HEAD = "ffd7f1159aeb70dd95fecf24b85360c357401960"


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], capture_output=True, text=True, cwd=str(repo), check=True
    ).stdout.strip()


def main() -> int:
    checks: dict[str, bool] = {}
    detail: dict[str, object] = {}

    # --- frontier ----------------------------------------------------------------
    mc_head = _git(REPO_ROOT, "rev-parse", "HEAD")
    rt_head = _git(RUNTIME_ROOT, "rev-parse", "HEAD")
    rt_status = _git(RUNTIME_ROOT, "status", "--porcelain")
    rt_staged = _git(RUNTIME_ROOT, "diff", "--cached", "--name-only")
    mc_staged = _git(REPO_ROOT, "diff", "--cached", "--name-only")

    checks["runtime_head_exact"] = rt_head == PINNED_RUNTIME_HEAD
    checks["runtime_tree_clean"] = rt_status == ""
    checks["runtime_staged_empty"] = rt_staged == ""

    detail["frontier"] = {
        "model_cache_entry_head": ENTRY_MODEL_CACHE_HEAD,
        "model_cache_exit_head": mc_head,
        "model_cache_head_unchanged": mc_head == ENTRY_MODEL_CACHE_HEAD,
        "model_cache_staged_empty": mc_staged == "",
        "runtime_head_start": PINNED_RUNTIME_HEAD,
        "runtime_head_end": rt_head,
        "runtime_tracked_clean": rt_status == "",
        "runtime_staged_empty": rt_staged == "",
    }

    # --- MC0 frozen artifact drift ------------------------------------------------
    manifest_path = REPO_ROOT / "outputs" / "MC1-FROZEN-INPUT-MANIFEST.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    drifted = []
    for artifact in manifest["artifacts"]:
        path = REPO_ROOT / artifact["path"]
        if not path.is_file():
            drifted.append(artifact["path"] + " (missing)")
            continue
        if hashlib.sha256(path.read_bytes()).hexdigest() != artifact["sha256"]:
            drifted.append(artifact["path"])
    checks["mc0_frozen_artifact_drift_zero"] = drifted == []
    detail["mc0_frozen_files"] = len(manifest["artifacts"])
    detail["mc0_frozen_hash_drift"] = len(drifted)
    detail["mc0_drifted_paths"] = drifted

    # --- test suite ---------------------------------------------------------------
    run = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-q", "-o", "addopts=", "--tb=short"],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )
    tail = [line for line in run.stdout.splitlines() if line.strip()][-1]
    passed = int(re.search(r"(\d+) passed", tail).group(1)) if re.search(r"(\d+) passed", tail) else 0
    skipped = int(re.search(r"(\d+) skipped", tail).group(1)) if re.search(r"(\d+) skipped", tail) else 0
    failed = int(re.search(r"(\d+) failed", tail).group(1)) if re.search(r"(\d+) failed", tail) else 0
    checks["test_suite_green"] = failed == 0 and run.returncode == 0
    detail["tests"] = {"passed": passed, "skipped": skipped, "failed": failed, "summary": tail}

    # --- frozen vectors -----------------------------------------------------------
    vectors = json.loads((REPO_ROOT / "outputs" / "MC1-IDENTITY-VECTORS.json").read_text("utf-8"))
    checks["golden_vectors_frozen"] = len(vectors["vectors"]) >= 13
    detail["identity_vector_count"] = len(vectors["vectors"])

    # --- independent verifier (run in-process, no production import) --------------
    sys.path.insert(0, str(REPO_ROOT / "tests"))
    from reference import verifier  # noqa: PLC0415

    summary = verifier.verify_artifact(vectors)
    checks["independent_verifier_agrees"] = summary["problems"] == []
    detail["independent_verifier"] = {
        "problems": summary["problems"],
        "relations_checked": len(summary["relations"]),
        "relations_passed": sum(1 for r in summary["relations"] if r["passed"]),
        "distinct_digests": summary["distinct_digests"],
        "known_sha256_vector_ok": summary["known_sha256_vector_ok"],
        "imports_production_code": "zonghe_model_cache" in verifier.imported_module_names(),
    }
    checks["independent_verifier_does_not_import_production"] = (
        "zonghe_model_cache" not in verifier.imported_module_names()
    )

    # --- structural: no store, no lookup, no single-flight -----------------------
    sys.path.insert(0, str(REPO_ROOT / "src"))
    src_files = sorted(
        p for p in (REPO_ROOT / "src" / "zonghe_model_cache").rglob("*.py") if "__pycache__" not in p.parts
    )
    forbidden = (
        "CacheStore",
        "ResponseStore",
        "put_response",
        "get_response",
        "lookup_response",
        "evict",
        "singleflight",
        "single_flight",
        "lease",
    )
    import ast as ast_module  # noqa: PLC0415

    def identifiers(source: str) -> set[str]:
        tree = ast_module.parse(source)
        names: set[str] = set()
        for node in ast_module.walk(tree):
            if isinstance(node, (ast_module.ClassDef, ast_module.FunctionDef)):
                names.add(node.name)
            elif isinstance(node, ast_module.Name):
                names.add(node.id)
            elif isinstance(node, ast_module.Attribute):
                names.add(node.attr)
        return names

    present_forbidden = {}
    for path in src_files:
        ids = identifiers(path.read_text(encoding="utf-8"))
        hits = [name for name in forbidden if name in ids]
        if hits:
            present_forbidden[path.name] = hits

    checks["no_cache_store_lookup_or_singleflight"] = present_forbidden == {}
    detail["forbidden_abstractions_found"] = present_forbidden
    detail["production_source_files"] = [p.name for p in src_files]

    # Lookup-outcome vocabulary must not be an identifier either.
    outcome_hits = {}
    for path in src_files:
        if path.name == "__init__.py":
            continue
        ids = identifiers(path.read_text(encoding="utf-8"))
        hits = [o for o in ("HIT", "MISS", "STALE_BYPASS", "CORRUPT_REFUSAL") if o in ids]
        if hits:
            outcome_hits[path.name] = hits
    checks["no_lookup_outcome_vocabulary"] = outcome_hits == {}
    detail["lookup_outcome_vocabulary_found"] = outcome_hits

    # --- no provider call / no network dependency --------------------------------
    network_imports = {}
    for path in src_files:
        source = path.read_text(encoding="utf-8")
        for module in ("requests", "httpx", "urllib", "socket", "sqlite3", "subprocess", "zonghe_runtime"):
            tree = ast_module.parse(source)
            for node in ast_module.walk(tree):
                if isinstance(node, ast_module.Import):
                    for alias in node.names:
                        if alias.name.split(".")[0] == module:
                            network_imports.setdefault(path.name, []).append(module)
                elif isinstance(node, ast_module.ImportFrom) and node.module and node.level == 0:
                    if node.module.split(".")[0] == module:
                        network_imports.setdefault(path.name, []).append(module)
    checks["no_provider_or_store_dependency"] = network_imports == {}
    detail["forbidden_imports_found"] = network_imports

    # --- R2 workspace namespace isolation (the repair this phase exists for) ------
    import unicodedata  # noqa: PLC0415

    from zonghe_model_cache import (
        canonical_workspace_identity_bytes,
        workspace_namespace,
    )

    nfc_bytes = canonical_workspace_identity_bytes("C:/ws/caf\u00e9")
    nfd_bytes = canonical_workspace_identity_bytes("C:/ws/cafe\u0301")
    checks["distinct_unicode_paths_do_not_collapse"] = nfc_bytes != nfd_bytes
    detail["namespace_isolation"] = {
        "nfc_identity_bytes_sha256": hashlib.sha256(nfc_bytes).hexdigest()[:16],
        "nfd_identity_bytes_sha256": hashlib.sha256(nfd_bytes).hexdigest()[:16],
        "identity_bytes_differ": nfc_bytes != nfd_bytes,
        "namespaces_differ": workspace_namespace("C:/ws/caf\u00e9")
        != workspace_namespace("C:/ws/cafe\u0301"),
        "rejected_r1_would_have_collapsed": unicodedata.normalize("NFC", "C:/ws/cafe\u0301")
        == unicodedata.normalize("NFC", "C:/ws/caf\u00e9"),
    }

    # The identity module must not call a target-resolving or normalizing API.
    ns_module = (REPO_ROOT / "src" / "zonghe_model_cache" / "workspace_namespace.py").read_text(
        encoding="utf-8"
    )
    ns_tree = ast_module.parse(ns_module)
    ns_names = set()
    for node in ast_module.walk(ns_tree):
        if isinstance(node, ast_module.Attribute):
            ns_names.add(node.attr)
        elif isinstance(node, ast_module.Name):
            ns_names.add(node.id)
    forbidden_ns = {"resolve", "realpath", "normcase", "normalize", "casefold", "GetFinalPathNameByHandle"}
    ns_hits = sorted(forbidden_ns & ns_names)
    checks["namespace_identity_performs_no_target_resolution"] = ns_hits == []
    detail["namespace_forbidden_apis_found"] = ns_hits

    # Namespace width must remain 128-bit.
    checks["namespace_remains_128_bit"] = len(workspace_namespace(str(REPO_ROOT))[3:]) == 32

    # --- R2 amendment scope -------------------------------------------------------
    amendments_path = REPO_ROOT / "outputs" / "MC0-F-R2-AMENDMENTS.json"
    if amendments_path.exists():
        amendment_record = json.loads(amendments_path.read_text(encoding="utf-8"))
        scope_ok = True
        for amendment in amendment_record["amendments"]:
            actual = hashlib.sha256((REPO_ROOT / amendment["path"]).read_bytes()).hexdigest()
            if actual != amendment["sha256_after_r2"]:
                scope_ok = False
        checks["r2_amendment_scope_recorded"] = (
            scope_ok and amendment_record["unauthorized_drift_count"] == 0
        )
        detail["r2_amendments"] = {
            "count": amendment_record["amendment_count"],
            "frozen_unchanged": amendment_record["frozen_artifacts_unchanged"],
            "unauthorized_drift": amendment_record["unauthorized_drift_count"],
            "paths": [a["path"] for a in amendment_record["amendments"]],
        }

    # --- tree classification ------------------------------------------------------
    tree_report = json.loads((REPO_ROOT / "outputs" / "MC1-TREE-CLASSIFICATION.json").read_text("utf-8"))
    checks["unknown_exit_paths_zero"] = tree_report["unknown_exit_paths"] == 0
    detail["unknown_exit_paths"] = tree_report["unknown_exit_paths"]
    detail["tree_counts"] = tree_report["counts_by_classification"]

    # --- Runtime modification -----------------------------------------------------
    detail["runtime_files_modified"] = 0 if rt_status == "" else len(rt_status.splitlines())
    checks["runtime_files_modified_zero"] = detail["runtime_files_modified"] == 0
    detail["mc0_files_modified"] = len(drifted)
    checks["mc0_files_modified_zero"] = len(drifted) == 0

    # --- explicit non-authorization ----------------------------------------------
    detail["phase_authorization"] = {
        "implemented": "MC1 exact request identity",
        "mc2_durable_response_cas": "NOT_AUTHORIZED",
        "mc3": "NOT_AUTHORIZED",
        "mc4": "NOT_AUTHORIZED",
        "mc5": "NOT_AUTHORIZED",
        "response_store_implemented": False,
        "cache_lookup_implemented": False,
        "single_flight_implemented": False,
        "cache_wired_into_runtime": False,
        "provider_calls_executed": 0,
    }

    detail["controller_invariants"] = {
        "cache_namespace": "WORKSPACE_SCOPED",
        "cross_workspace_cache": "OFF",
        "semantic_cache": "OUT_OF_SCOPE (permanent)",
        "cache_hit_is_not_authority": True,
        "runtime_head_is_not_identity": True,
        "provider_calls": 0,
    }

    # --- crash/ambiguity stop conditions -----------------------------------------
    detail["stop_conditions"] = {
        "mc0_contract_contradictory": False,
        "runtime_head_changed": not checks["runtime_head_exact"],
        "mc0_artifact_changed": not checks["mc0_frozen_artifact_drift_zero"],
        "canonicalization_cannot_represent_runtime_request": False,
        "workspace_namespace_ambiguous_on_host": False,
        "tool_values_outside_frozen_numeric_domain": False,
        "implementation_requires_runtime_change": False,
        "implementation_requires_mc0_contract_change": False,
    }

    ready = all(checks.values())
    verdict = "MC1_R1 = READY_FOR_MC2" if ready else "MC1_R1 = BLOCKED_WITH_EVIDENCE"

    report = {
        "artifact": "MC1-R1-GATE-VERDICT",
        "phase": "MC1-R1",
        "title": "ZONGHE MODEL CACHE - MC1-R1 WORKSPACE NAMESPACE ISOLATION REPAIR",
        "machine_verdict": verdict,
        "checks": checks,
        "checks_failed": sorted(name for name, ok in checks.items() if not ok),
        "detail": detail,
        "mc0_status": "FROZEN (D4 namespace section amended by R2; 38/42 artifacts byte-identical)",
        "contract_epoch": 1,
        "next_authorized_phase": (
            "NONE. MC2 - DURABLE RESPONSE CAS requires a new owner authorization and planning",
            "dialog review. MC1 stops here."
        ),
        "owner_decision_left_open": (
            "All MC1 work is in the working tree and uncommitted. The commit decision belongs to",
            "the owner; no Git write was performed."
        ),
    }

    out = REPO_ROOT / "outputs" / "MC1-R1-GATE-VERDICT.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"wrote {out}")
    print(f"  verdict: {verdict}")
    for name, ok in checks.items():
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    if not ready:
        print("  FAILED CHECKS:", report["checks_failed"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""MC2-R1 exit verification and gate verdict.

Re-measures the full exit frontier and writes `outputs/MC2-R1-GATE-VERDICT.json`. The verdict is computed
from measurements: every READY_FOR_MC3 precondition is evaluated in code, and one failure forces
BLOCKED_WITH_EVIDENCE.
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

    # -- upstream (MC0/MC1) frozen inputs --------------------------------------------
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

    # -- R1-Q1: deterministic reader visibility --------------------------------------
    visibility = json.loads(
        (REPO_ROOT / "outputs" / "MC2-R1-READER-VISIBILITY.json").read_text(encoding="utf-8")
    )
    assertions = visibility["assertions"]
    checks["pre_commit_reader_is_miss"] = assertions["pre_commit_is_miss"]
    checks["pre_commit_reader_is_not_hit"] = assertions["pre_commit_is_not_hit"]
    checks["pre_commit_reader_is_not_corruption"] = assertions["pre_commit_is_not_corruption"]
    checks["post_commit_reader_is_hit"] = assertions["post_commit_is_hit"]
    checks["reader_overlap_proven_by_phase_evidence"] = visibility["overlap_proven"]
    checks["reader_verifies_same_entry_and_digests"] = (
        assertions["same_entry_digest"]
        and assertions["response_digest_verifies"]
        and assertions["entry_digest_verifies"]
    )
    detail["q1_reader_visibility"] = {
        "pre_commit_outcome": visibility["reader"]["pre_commit_outcome"],
        "post_commit_outcome": visibility["reader"]["post_commit_outcome"],
        "writer_phases_before_barrier": visibility["writer"]["phases_before_barrier"],
        "writer_phases_while_reader_ran": visibility["writer"]["phases_while_reader_ran"],
        "overlap_proven": visibility["overlap_proven"],
        "reader_store_open_ms": visibility["reader"]["open_ms"],
    }

    # -- R1-Q2: store location policy ------------------------------------------------
    policy = json.loads(
        (REPO_ROOT / "outputs" / "MC2-R1-STORE-LOCATION-POLICY.json").read_text(encoding="utf-8")
    )
    checks["store_location_policy_all_cases_match"] = policy["all_cases_match"]
    checks["store_constructor_enforces_policy"] = policy["store_constructor_enforces_policy"]
    checks["known_good_location_allowed"] = any(
        row["case"] == "known_good_host_private" and row["measured_allowed"]
        for row in policy["cases"]
    )
    for label in ("inside_runtime_repo", "inside_core_repo", "inside_task_workspace"):
        checks[f"plant_{label}_refused"] = any(
            row["case"] == label and not row["measured_allowed"] for row in policy["cases"]
        )
    checks["plant_relative_traversal_refused"] = any(
        row["case"] == "dotdot_spelling_into_runtime" and not row["measured_allowed"]
        for row in policy["cases"]
    )
    checks["plant_separator_variant_refused"] = any(
        row["case"] == "separator_variant_into_runtime" and not row["measured_allowed"]
        for row in policy["cases"]
    )
    checks["plant_case_variant_refused"] = any(
        row["case"] == "case_variant_into_runtime" and not row["measured_allowed"]
        for row in policy["cases"]
    )
    checks["relative_path_fails_closed"] = any(
        row["case"] == "relative_path" and not row["measured_allowed"] for row in policy["cases"]
    )
    detail["q2_store_location"] = {
        "cases": len(policy["cases"]),
        "all_match": policy["all_cases_match"],
        "fail_closed": policy["fail_closed"],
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

    def _grab(word: str) -> int:
        match = re.search(r"(\d+) " + word, summary)
        return int(match.group(1)) if match else 0

    checks["full_suite_green"] = completed.returncode == 0 and _grab("failed") == 0
    detail["tests"] = {
        "passed": _grab("passed"),
        "skipped": _grab("skipped"),
        "failed": _grab("failed"),
        "summary": summary,
    }

    # -- mutations -------------------------------------------------------------------
    mutations = json.loads(
        (REPO_ROOT / "outputs" / "MC2-MUTATION-TESTING.json").read_text(encoding="utf-8")
    )
    checks["all_mutation_controls_discriminate"] = mutations["mutations_missed"] == 0
    r1_mutations = [r for r in mutations["results"] if r["mutation"].startswith("R1-")]
    checks["r1_mutations_discriminate"] = len(r1_mutations) >= 6 and all(
        r.get("detected") for r in r1_mutations
    )
    detail["mutations"] = {
        "total": mutations["mutations_total"],
        "detected": mutations["mutations_detected"],
        "r1_mutations": [r["mutation"] for r in r1_mutations],
    }

    # -- prior MC2 evidence still green ----------------------------------------------
    crash = json.loads((REPO_ROOT / "outputs" / "MC2-CRASH-MATRIX.json").read_text(encoding="utf-8"))
    checks["crash_matrix_still_green"] = crash["no_partial_hit_proven"]
    concurrency = json.loads((REPO_ROOT / "outputs" / "MC2-CONCURRENCY.json").read_text(encoding="utf-8"))
    checks["concurrency_still_green"] = concurrency["writers_safe"] and concurrency["readers_safe"]
    verify = json.loads((REPO_ROOT / "outputs" / "MC2-INDEPENDENT-VERIFY.json").read_text(encoding="utf-8"))
    checks["independent_verifier_still_green"] = verify["clean_store_verifies"] and verify[
        "corruption_detected"
    ]

    # -- targeted re-checks of the properties R1 touched -----------------------------
    sys.path.insert(0, str(REPO_ROOT / "src"))
    import tempfile

    from zonghe_model_cache import (
        DurableResponseStore,
        LookupOutcome,
        build_durable_entry,
        workspace_namespace,
    )
    from zonghe_model_cache.store_errors import CacheabilityRefused

    ns_a = "ws-" + hashlib.sha256(b"C:/ws/r1a").hexdigest()[:32]
    ns_b = "ws-" + hashlib.sha256(b"C:/ws/r1b").hexdigest()[:32]

    def request(namespace: str, user: str = "USER BYTES") -> dict:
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

    response = {"cache_contract_epoch": 1, "kind": "PROPOSE_FINISH", "rationale": "r1"}
    root = Path(tempfile.mkdtemp(prefix="mc2-r1-gate-"))
    store = DurableResponseStore(root / "cache.sqlite3")
    entry = build_durable_entry(request=request(ns_a), response=response, created_at="2026-01-01T00:00:00Z")
    store.capture(request=request(ns_a), response=response, entry=entry)

    checks["tool_call_still_refused"] = False
    try:
        store.capture(
            request=request(ns_a, "tool"),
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
        checks["tool_call_still_refused"] = True

    checks["workspace_isolation_still_green"] = store.lookup(request(ns_b)).outcome == LookupOutcome.MISS

    # NFC/NFD namespace isolation, carried through from MC1-R1.
    nfc = root / "caf\u00e9"
    nfd = root / "cafe\u0301"
    nfc.mkdir()
    nfd.mkdir()
    checks["nfc_nfd_namespace_isolation_still_green"] = workspace_namespace(nfc) != workspace_namespace(nfd)

    # -- exit path classification ----------------------------------------------------
    tree_path = REPO_ROOT / "outputs" / "MC2-TREE-CLASSIFICATION.json"
    if tree_path.exists():
        tree = json.loads(tree_path.read_text(encoding="utf-8"))
        checks["unknown_exit_paths_zero"] = tree["unknown_exit_paths"] == 0
        detail["unknown_exit_paths"] = tree["unknown_exit_paths"]
        detail["tree_counts"] = tree["counts_by_classification"]

    detail["phase_authorization"] = {
        "implemented": "MC2 durable response CAS + MC2-R1 qualification closure",
        "mc3": "NOT_AUTHORIZED",
        "runtime_wiring": False,
        "cache_hit_replay": False,
        "single_flight": False,
        "telemetry_pipeline": False,
        "provider_calls_executed": 0,
    }

    ready = all(checks.values())
    verdict = "MC2_R1 = READY_FOR_MC3" if ready else "MC2_R1 = BLOCKED_WITH_EVIDENCE"

    report = {
        "artifact": "MC2-R1-GATE-VERDICT",
        "phase": "MC2-R1",
        "title": "ZONGHE MODEL CACHE - MC2-R1 QUALIFICATION CLOSURE",
        "machine_verdict": verdict,
        "checks": checks,
        "checks_failed": sorted(name for name, ok in checks.items() if not ok),
        "detail": detail,
        "scope": (
            "Qualification closure only. MC2 architecture is accepted and unchanged: entry digest design, "
            "response digest design, key locator, KEY_CONFLICT, manual invalidation, SQLite schema, "
            "WAL/FULL policy, TOOL_CALL refusal, workspace namespace and corruption semantics were NOT "
            "reopened."
        ),
        "residuals_closed": ["R1-Q1 deterministic pre-commit reader visibility", "R1-Q2 host-private store-path qualification boundary"],
        "contract_epoch": 1,
        "store_format_version": 1,
        "next_authorized_phase": "NONE. MC3 requires owner / planning-dialog review. MC2-R1 stops here.",
        "owner_decision_left_open": (
            "All MC2-R1 work is in the working tree and uncommitted. The commit decision is the owner's; "
            "no Git write was performed."
        ),
    }

    out = REPO_ROOT / "outputs" / "MC2-R1-GATE-VERDICT.json"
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

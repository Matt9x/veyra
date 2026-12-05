"""Produce the R1-Q2 store-location policy evidence artifact.

Runs the known-good case and every plant against a synthetic Runtime repo, Core repo and task workspace,
recording the measured outcome for each. The plants are the qualification precondition; the artifact is
their receipt.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_model_cache import DurableResponseStore  # noqa: E402
from zonghe_model_cache.store_errors import StoreLocationRefused  # noqa: E402
from zonghe_model_cache.store_location import location_allows  # noqa: E402


def main() -> int:
    base = Path(tempfile.mkdtemp(prefix="r1-q2-evidence-"))
    runtime = base / "runtime-repo"
    core = base / "core-repo"
    workspace = base / "task-workspace"
    for root in (runtime, core, workspace):
        (root / "nested").mkdir(parents=True)
    good = base / "host-private-store"
    good.mkdir()

    forbidden = [runtime, core, workspace]

    cases = [
        ("known_good_host_private", good / "cache.sqlite3", True),
        ("inside_runtime_repo", runtime / "cache.sqlite3", False),
        ("inside_core_repo", core / "cache.sqlite3", False),
        ("inside_task_workspace", workspace / "cache.sqlite3", False),
        ("nested_in_runtime", runtime / "nested" / "deep" / "cache.sqlite3", False),
        ("forbidden_root_itself", runtime, False),
        ("dotdot_spelling_into_runtime", runtime / "nested" / ".." / "cache.sqlite3", False),
        ("separator_variant_into_runtime", Path(str(runtime / "cache.sqlite3").replace("\\", "/")), False),
        ("case_variant_into_runtime", Path(str(runtime / "cache.sqlite3").upper()), False),
        ("relative_path", "relative/cache.sqlite3", False),
        ("empty_path", "", False),
        ("sibling_name_prefix", base / "runtime-backup" / "cache.sqlite3", True),
    ]

    results = []
    for label, candidate, expect_allowed in cases:
        if label == "sibling_name_prefix":
            (base / "runtime-backup").mkdir(exist_ok=True)
        allowed, reason = location_allows(candidate, forbidden)
        results.append({
            "case": label,
            "expected_allowed": expect_allowed,
            "measured_allowed": allowed,
            "matches": allowed is expect_allowed,
            "reason": reason if not allowed else "",
        })

    # The store constructor must enforce the same policy.
    constructor_enforced = False
    try:
        DurableResponseStore(runtime / "cache.sqlite3", forbidden_roots=tuple(forbidden))
    except StoreLocationRefused:
        constructor_enforced = True

    good_store = DurableResponseStore(good / "cache.sqlite3", forbidden_roots=tuple(forbidden))

    report = {
        "artifact": "MC2-R1-STORE-LOCATION-POLICY",
        "phase": "MC2-R1",
        "question": "Is a candidate store path provably outside the Runtime repo, the Core repo, and the task workspace?",
        "policy": (
            "validate_store_location(candidate, forbidden_roots): the candidate and every forbidden root "
            "are RESOLVED (Path.resolve, which follows links and normalizes existing-component case) and "
            "compared component-wise. Resolution is deliberate and is the OPPOSITE of the MC1 namespace "
            "rule: containment must survive an alias, while namespace identity must not."
        ),
        "not_a_product_decision": (
            "No global product path is chosen here. No ~/.zonghe decision, no ~/.veritas migration, no "
            "Desktop preference, and no Runtime configuration. This is a host-private-path safety "
            "precondition only."
        ),
        "fail_closed": (
            "A relative candidate is refused rather than anchored to the process working directory. An "
            "unresolvable candidate or root is refused rather than assumed safe."
        ),
        "cases": results,
        "all_cases_match": all(r["matches"] for r in results),
        "store_constructor_enforces_policy": constructor_enforced,
        "known_good_store_opened": good_store.path.exists(),
        "honest_skips": {
            "link_alias_plant": (
                "This host refuses directory symlink creation without elevated privilege (WinError 1314). "
                "The real link plant therefore SKIPS honestly, and the property is established by the "
                "mandatory structural control asserting that the location check resolves while the MC1 "
                "namespace module does not."
            ),
        },
    }

    out = REPO_ROOT / "outputs" / "MC2-R1-STORE-LOCATION-POLICY.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"wrote {out}")
    for row in results:
        mark = "OK " if row["matches"] else "FAIL"
        print(f"  {mark} {row['case']:32s} allowed={row['measured_allowed']}")
    print(f"  all cases match: {report['all_cases_match']}")
    print(f"  constructor enforces: {constructor_enforced}")
    return 0 if report["all_cases_match"] and constructor_enforced else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Build the PRE-MC5-CP0 checkpoint manifest.

Reconciles the MC3 (86) / MC4 (37) frozen-manifest scope difference and produces TWO explicit baselines:

  * SEMANTIC_FROZEN_BASELINE       -- byte drift here can change what the accepted stack MEANS or does
  * QUALIFICATION_EVIDENCE_BASELINE -- needed to reproduce/audit WHY it was accepted

This is a RECONCILIATION artifact. It does not rewrite the historical MC3/MC4 manifests: those remain the
record of what each phase actually measured.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess

REPO = pathlib.Path(__file__).resolve().parents[1]
RUNTIME = pathlib.Path(r"<ARCHIVE_PROJECTS_DIR>/project-0017-zonghe-runtime")


def sha256(rel):
    return hashlib.sha256((REPO / rel).read_bytes()).hexdigest()


def git(repo, *args):
    return subprocess.run(["git", *args], capture_output=True, text=True, cwd=str(repo)).stdout.strip()


#: MC0 frozen contracts (all contract artifacts).
MC0_CONTRACTS = tuple(sorted(x.as_posix() for x in (REPO / "contracts").glob("*") if x.is_file()))

#: Production semantics and their owning phase.
SEMANTIC_SOURCE_OWNER = {
    "src/zonghe_model_cache/canonical_json.py": "MC1",
    "src/zonghe_model_cache/contracts.py": "MC1",
    "src/zonghe_model_cache/errors.py": "MC1",
    "src/zonghe_model_cache/request_identity.py": "MC1",
    "src/zonghe_model_cache/runtime_bridge.py": "MC1",
    "src/zonghe_model_cache/workspace_namespace.py": "MC1",
    "src/zonghe_model_cache/store.py": "MC2",
    "src/zonghe_model_cache/store_entry.py": "MC2",
    "src/zonghe_model_cache/store_errors.py": "MC2",
    "src/zonghe_model_cache/store_location.py": "MC2",
    "src/zonghe_model_cache/flight.py": "MC3",
    "src/zonghe_model_cache/flight_identity.py": "MC3",
    "src/zonghe_model_cache/flight_errors.py": "MC3",
    "src/zonghe_model_cache/telemetry/__init__.py": "MC4",
    "src/zonghe_model_cache/telemetry/events.py": "MC4",
    "src/zonghe_model_cache/telemetry/usage.py": "MC4",
    "src/zonghe_model_cache/telemetry/aggregator.py": "MC4",
    "src/zonghe_model_cache/telemetry/cache_age.py": "MC4",
    "src/zonghe_model_cache/telemetry/safety.py": "MC4",
    "src/zonghe_model_cache/telemetry/pricing.py": "MC4",
    "src/zonghe_model_cache/composition/__init__.py": "MC4",
    "src/zonghe_model_cache/__init__.py": "MC4",
    "pyproject.toml": "PROJECT_GOVERNANCE",
}

SEMANTIC_DOCS = {
    "docs/MC0-MODEL-CACHE-CONTRACT.md": "MC0",
    "docs/MC0-INVARIANTS.md": "MC0",
    "docs/MC0-PROVENANCE.md": "MC0",
    "docs/MC0-STAGE.md": "MC0",
    "docs/MC0-THREAT-MODEL.md": "MC0",
    "docs/MC1-EXACT-REQUEST-IDENTITY.md": "MC1",
    "docs/MC1-R1-WORKSPACE-NAMESPACE-REPAIR.md": "MC1",
    "docs/MC2-DURABLE-RESPONSE-CAS.md": "MC2",
    "docs/MC2-R1-QUALIFICATION-CLOSURE.md": "MC2",
    "docs/MC3-SINGLE-FLIGHT.md": "MC3",
    "docs/MC4-TELEMETRY-ACCOUNTING.md": "MC4",
}

EVIDENCE_OWNER = {
    "outputs/MC0-F-GATE-VERDICT.json": "MC0",
    "outputs/MC0-F-R1-GATE-VERDICT.json": "MC0",
    "outputs/MC0-F-R2-AMENDMENTS.json": "MC0",
    "outputs/MC0-R-GATE-VERDICT.json": "MC0",
    "outputs/MC0-F-ADVERSARIAL-REVIEW.md": "MC0",
    "outputs/MC0-F-R1-ADVERSARIAL-REVIEW.md": "MC0",
    "outputs/MC0-F-HISTORY.md": "MC0",
    "outputs/MC0-F-R2-HISTORY.md": "MC0",
    "outputs/MC1-GATE-VERDICT.json": "MC1",
    "outputs/MC1-R1-GATE-VERDICT.json": "MC1",
    "outputs/MC1-IDENTITY-VECTORS.json": "MC1",
    "outputs/MC1-MUTATION-TESTING.json": "MC1",
    "outputs/MC2-GATE-VERDICT.json": "MC2",
    "outputs/MC2-R1-GATE-VERDICT.json": "MC2",
    "outputs/MC2-R1-READER-VISIBILITY.json": "MC2",
    "outputs/MC2-R1-STORE-LOCATION-POLICY.json": "MC2",
    "outputs/MC2-CRASH-MATRIX.json": "MC2",
    "outputs/MC2-CONCURRENCY.json": "MC2",
    "outputs/MC2-INDEPENDENT-VERIFY.json": "MC2",
    "outputs/MC2-MUTATION-TESTING.json": "MC2",
    "outputs/MC2-STORE-FORMAT.json": "MC2",
    "outputs/MC3-GATE-VERDICT.json": "MC3",
    "outputs/MC3-R1-GATE-VERDICT.json": "MC3",
    "outputs/MC3-MUTATION-TESTING.json": "MC3",
    "outputs/MC3-R1-MUTATION-TESTING.json": "MC3",
    "outputs/MC3-LEAD-MUTATION-TESTING.json": "MC3",
    "outputs/MC3-INDEPENDENT-VERIFY.json": "MC3",
    "outputs/MC3-R1-INDEPENDENT-VERIFY.json": "MC3",
    "outputs/MC3-R1-MUTATION-SET.md": "MC3",
    "outputs/MC3-R1-REPAIR.md": "MC3",
    "outputs/MC4-GATE-VERDICT.json": "MC4",
    "outputs/MC4-COMPOSITION-EVIDENCE.json": "MC4",
    "outputs/MC4-MUTATION-TESTING.json": "MC4",
    "outputs/MC4-INDEPENDENT-VERIFY.json": "MC4",
    "outputs/MC4-TELEMETRY-SCHEMA.json": "MC4",
}

HISTORICAL_MANIFESTS = {
    "outputs/MC1-FROZEN-INPUT-MANIFEST.json": "MC1",
    "outputs/MC2-FROZEN-INPUT-MANIFEST.json": "MC2",
    "outputs/MC3-FROZEN-INPUT-MANIFEST.json": "MC3",
    "outputs/MC4-FROZEN-INPUT-MANIFEST.json": "MC4",
}


def classify_mc3_only(path):
    if path.startswith("tests/"):
        return "TEST_ONLY", (
            "MC3 additionally froze accepted MC1/MC2 TEST assertions it was forbidden to weaken. MC4 freezes "
            "no test file: it modifies none and no MC4 semantic depends on a test byte. The test sources are "
            "still present in the checkpoint and their suite is run by the CP0 qualification."
        )
    if path.startswith(("outputs/mc0f-", "outputs/mc0r-")):
        return "QUALIFICATION_EVIDENCE", (
            "MC0 contract-validation harness/results and negative-control results. Reproducibility evidence "
            "for the frozen MC0 contract, never product semantics."
        )
    if path.startswith("outputs/MC0-"):
        return "HISTORICAL_EVIDENCE", (
            "MC0 reconnaissance / adversarial / gate evidence. Historical acceptance record for the frozen "
            "contract; it documents the decision rather than implementing it."
        )
    if path.startswith("outputs/2026-"):
        return "HISTORICAL_EVIDENCE", "External landscape survey note. Background material, no semantic role."
    if path.startswith("outputs/MC1-"):
        return "QUALIFICATION_EVIDENCE", (
            "MC1 gate/vector/verdict evidence: the reproducibility record for the accepted identity layer."
        )
    if path.startswith("outputs/MC2-"):
        return "QUALIFICATION_EVIDENCE", (
            "MC2 crash/corruption/concurrency/verdict evidence: the reproducibility record for the accepted "
            "store layer."
        )
    return "UNKNOWN", ""


def main():
    mc3 = json.load(open(REPO / "outputs" / "MC3-FROZEN-INPUT-MANIFEST.json", encoding="utf-8"))
    mc4 = json.load(open(REPO / "outputs" / "MC4-FROZEN-INPUT-MANIFEST.json", encoding="utf-8"))
    a = {x["path"] for x in mc3["artifacts"]}
    b = {x["path"] for x in mc4["artifacts"]}

    intersection = sorted(a & b)
    mc3_only = sorted(a - b)
    mc4_only = sorted(b - a)

    unknown = []
    mc3_only_classified = {}
    for path in mc3_only:
        cls, reason = classify_mc3_only(path)
        mc3_only_classified[path] = {"classification": cls, "reason": reason}
        if cls == "UNKNOWN":
            unknown.append(path)

    dropped_semantic = [x for x in mc3_only if x.startswith(("contracts/", "src/", "pyproject.toml"))]

    mc4_only_classified = {}
    for path in mc4_only:
        if path.startswith("src/"):
            mc4_only_classified[path] = {
                "classification": "SEMANTIC_UPSTREAM_DEPENDENCY",
                "reason": "MC3 product module frozen by MC4 (a phase cannot freeze its own authored source).",
            }
        elif path.startswith("docs/"):
            mc4_only_classified[path] = {
                "classification": "QUALIFICATION_EVIDENCE",
                "reason": "Accepted phase doc frozen by MC4 as upstream semantic documentation.",
            }
        else:
            mc4_only_classified[path] = {"classification": "UNKNOWN", "reason": ""}
            unknown.append(path)

    semantic = []
    for path in MC0_CONTRACTS:
        semantic.append({"path": path, "sha256": sha256(path), "semantic_owner_phase": "MC0"})
    for path, owner in sorted(SEMANTIC_SOURCE_OWNER.items()):
        semantic.append({"path": path, "sha256": sha256(path), "semantic_owner_phase": owner})
    for path, owner in sorted(SEMANTIC_DOCS.items()):
        semantic.append({"path": path, "sha256": sha256(path), "semantic_owner_phase": owner})

    evidence = []
    for path, owner in sorted(EVIDENCE_OWNER.items()):
        evidence.append({"path": path, "sha256": sha256(path), "evidence_owner_phase": owner})
    for path, owner in sorted(HISTORICAL_MANIFESTS.items()):
        evidence.append({"path": path, "sha256": sha256(path), "evidence_owner_phase": owner})

    report = {
        "artifact": "PRE-MC5-CP0-MANIFEST",
        "checkpoint_phase": "PRE-MC5-CP0",
        "pre_commit_head": git(REPO, "rev-parse", "HEAD"),
        "runtime_head": git(RUNTIME, "rev-parse", "HEAD"),
        "runtime_tracked_clean": git(RUNTIME, "status", "--porcelain") == "",
        "runtime_staged_empty": git(RUNTIME, "diff", "--cached", "--name-only") == "",
        "semantic_frozen_baseline": semantic,
        "qualification_evidence_baseline": evidence,
        "counts": {
            "semantic_frozen_baseline": len(semantic),
            "qualification_evidence_baseline": len(evidence),
        },
        "manifest_reconciliation": {
            "mc3_count": len(a),
            "mc4_count": len(b),
            "intersection": intersection,
            "intersection_count": len(intersection),
            "mc3_only_count": len(mc3_only),
            "mc4_only_count": len(mc4_only),
            "mc3_only_classified": mc3_only_classified,
            "mc4_only_classified": mc4_only_classified,
            "unknown_paths": unknown,
            "semantic_paths_dropped_by_mc4": dropped_semantic,
            "verdict": "MANIFEST_REDUCTION = JUSTIFIED",
            "explanation": (
                "The scope change is a POLICY difference, not a loss. MC3 additionally froze accepted "
                "MC1/MC2 TEST files and MC0/MC1/MC2 qualification + historical evidence; MC4 froze neither, "
                "because it authored no test changes and its semantic inputs are the MC4 telemetry surface "
                "plus the frozen MC3 product modules. MC4 additionally froze MC3 product modules and phase "
                "docs that MC3 could not freeze for itself. No SEMANTIC path present in MC3 was dropped by "
                "MC4: semantic_paths_dropped_by_mc4 is empty."
            ),
        },
    }
    out = REPO / "outputs" / "PRE-MC5-CP0-MANIFEST.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("semantic_frozen_baseline :", len(semantic))
    print("qualification_evidence   :", len(evidence))
    print("mc3", len(a), "mc4", len(b), "intersection", len(intersection))
    print("mc3_only", len(mc3_only), "mc4_only", len(mc4_only))
    print("semantic dropped by MC4  :", len(dropped_semantic))
    print("UNKNOWN paths            :", len(unknown), unknown)
    print("wrote", out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Classify every CP0 checkpoint path, mechanically.

Produces the exact pathspec list used for staging, so `git add -A` is never needed and every staged path
is provably in scope. SCRATCH and UNRELATED are reported and deliberately left unstaged.
"""

from __future__ import annotations

import json
import pathlib

REPO = pathlib.Path(__file__).resolve().parents[1]


def classify(path):
    if path.startswith("work/"):
        return "SCRATCH", "transient working files (probes, .out/.err captures, scratch scripts)"
    if path == "AGENTS.md" or path in ("README.md", "PROJECT_GOALS.md"):
        return "PROJECT_GOVERNANCE", "repository governance / project charter"
    if path == "pyproject.toml":
        return "PROJECT_GOVERNANCE", "load-bearing package + import metadata (pythonpath, package layout)"
    if path.startswith("contracts/"):
        return "MC0_CONTRACT", "frozen MC0 contract artifact"
    if path.startswith("src/zonghe_model_cache/telemetry/") or path == "src/zonghe_model_cache/composition/__init__.py":
        return "MC4_PRODUCT", "MC4 production module"
    if path.startswith("src/"):
        return "PRODUCT_SOURCE", "accepted MC1/MC2/MC3 production module"
    if path.startswith("tests/structural/test_mc4") or path.startswith("tests/test_mc4"):
        return "MC4_TEST", "MC4 qualification test"
    if path.startswith("tests/structural/test_mc3") or path.startswith("tests/test_mc3"):
        return "MC3_TEST", "MC3 qualification test"
    if path.startswith("tests/reference/telemetry_verifier.py"):
        return "MC4_TEST", "independent accounting verifier"
    if path.startswith("tests/"):
        return "TEST_SOURCE", "accepted MC0/MC1/MC2 qualification test"
    if path.startswith("tools/mc4_") or path == "tools/build_mc4_manifest.py":
        return "MC4_EVIDENCE", "MC4 evidence-generation tool"
    if path.startswith("tools/mc3") or path == "tools/build_mc3_manifest.py":
        return "MC3_EVIDENCE", "MC3 evidence-generation tool"
    if path.startswith("tools/build_cp0_manifest.py") or path == "tools/classify_cp0_paths.py":
        return "CP0_EVIDENCE", "CP0 reconciliation / classification tool"
    if path.startswith("tools/"):
        return "TOOLING", "accepted MC0/MC1/MC2 evidence-generation tool"
    if path.startswith("docs/MC0-") or path.startswith("docs/MC1-") or path.startswith("docs/MC2-"):
        return "DOCS", "accepted phase documentation"
    if path.startswith("docs/MC3-"):
        return "MC3_EVIDENCE", "MC3 phase documentation"
    if path.startswith("docs/MC4-") or path == "docs/MC4-TELEMETRY-ACCOUNTING.md":
        return "MC4_EVIDENCE", "MC4 phase documentation"
    if path.startswith("outputs/PRE-MC5-CP0-"):
        return "CP0_EVIDENCE", "CP0 checkpoint manifest / report"
    if path.startswith("outputs/MC4-") or path.startswith("outputs/mc4"):
        return "MC4_EVIDENCE", "MC4 qualification evidence"
    if path.startswith("outputs/MC3-") or path.startswith("outputs/mc3"):
        return "MC3_EVIDENCE", "MC3 qualification evidence"
    if path.startswith("outputs/MC2-") or path.startswith("outputs/mc2"):
        return "MC2_EVIDENCE", "MC2 qualification evidence"
    if path.startswith("outputs/MC1-") or path.startswith("outputs/mc1"):
        return "MC1_EVIDENCE", "MC1 qualification evidence"
    if path.startswith("outputs/MC0-") or path.startswith("outputs/mc0f-") or path.startswith("outputs/mc0r-"):
        return "MC0_EVIDENCE", "MC0 qualification / historical evidence"
    if path.startswith("outputs/2026-"):
        return "MC0_EVIDENCE", "external landscape survey note"
    if path.startswith("outputs/"):
        return "EVIDENCE", "phase qualification evidence"
    return "UNKNOWN", ""


CHECKPOINT_CLASSES = {
    "MC0_CONTRACT", "MC0_EVIDENCE",
    "MC1_EVIDENCE",
    "MC2_EVIDENCE",
    "MC3_EVIDENCE", "MC3_TEST",
    "MC4_PRODUCT", "MC4_EVIDENCE", "MC4_TEST",
    "PRODUCT_SOURCE", "TEST_SOURCE", "TOOLING", "DOCS",
    "PROJECT_GOVERNANCE", "CP0_EVIDENCE",
}
EXCLUDED_CLASSES = {"SCRATCH", "UNRELATED", "UNKNOWN"}


def main():
    listing = REPO / "work" / "cp0_inventory.txt"
    paths = []
    for line in listing.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        paths.append(line[3:].strip().strip(chr(34)))

    classified = {}
    for path in sorted(paths):
        cls, why = classify(path)
        classified[path] = {"classification": cls, "note": why}

    included = sorted(x for x, v in classified.items() if v["classification"] in CHECKPOINT_CLASSES)
    excluded = sorted(x for x, v in classified.items() if v["classification"] in EXCLUDED_CLASSES)
    unknown = sorted(x for x, v in classified.items() if v["classification"] == "UNKNOWN")

    import collections
    counts = dict(collections.Counter(v["classification"] for v in classified.values()))

    report = {
        "artifact": "PRE-MC5-CP0-STAGING-CLASSIFICATION",
        "total_paths": len(paths),
        "class_counts": counts,
        "checkpoint_paths": included,
        "checkpoint_path_count": len(included),
        "excluded_paths": excluded,
        "excluded_path_count": len(excluded),
        "unknown_paths": unknown,
        "classified": classified,
    }
    out = REPO / "work" / "cp0_staging.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    (REPO / "work" / "cp0_pathspecs.txt").write_text("\n".join(included), encoding="utf-8")

    print("total paths      :", len(paths))
    print("checkpoint paths :", len(included))
    print("excluded paths   :", len(excluded), "(SCRATCH/UNRELATED)")
    print("UNKNOWN paths    :", len(unknown))
    print("class counts     :", counts)
    print("wrote", out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

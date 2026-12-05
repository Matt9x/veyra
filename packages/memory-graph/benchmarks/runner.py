"""Benchmark runner: M01–M14, frozen expected JSON, six metrics.

Usage:
    python benchmarks/runner.py                     # verify against frozen JSON
    python benchmarks/runner.py --update            # (re)freeze expected JSON
    python benchmarks/runner.py --determinism-replay  # double run, byte-compare

No model, no LLM, no network. Fresh in-memory DB per scenario, fixed stepped
clock, fixed caller-supplied ids.
"""

from __future__ import annotations

import argparse
import importlib
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "benchmarks"))

import harness  # noqa: E402
import metrics  # noqa: E402
from veritas_memory_graph import MemoryGraph  # noqa: E402

SCENARIO_IDS = [f"m{i:02d}" for i in range(1, 15)]
EXPECTED_DIR = pathlib.Path(__file__).resolve().parent / "expected"


def run_scenario(mod) -> tuple[dict, bool]:
    """Fresh isolated graph per scenario; returns (document, invariants_ok)."""
    clock = harness.SteppedClock()
    mg = MemoryGraph(":memory:", clock=clock)
    try:
        mod.build(mg, clock)
        steps = mod.exercise(mg)
        doc = harness.doc(mod.NAME, steps)
        report = mg.verify_invariants()
        return doc, report.ok
    finally:
        mg.close()


def load_scenario(sid: str):
    return importlib.import_module(f"scenarios.{sid}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--update", action="store_true",
                        help="(re)freeze expected JSON from actual output")
    parser.add_argument("--determinism-replay", action="store_true",
                        help="run all scenarios twice; outputs must be "
                             "byte-identical")
    args = parser.parse_args()

    per_scenario = []
    invariant_ok = True
    failures = []
    first_pass = {}

    for run in (1, 2) if args.determinism_replay else (1,):
        for sid in SCENARIO_IDS:
            mod = load_scenario(sid)
            doc, invariants = run_scenario(mod)
            invariant_ok = invariant_ok and invariants
            canonical = harness.canonical(doc)
            if args.determinism_replay:
                if run == 1:
                    first_pass[sid] = canonical
                elif first_pass.get(sid) != canonical:
                    failures.append(f"{sid}: determinism replay mismatch")
                continue

            expected_path = EXPECTED_DIR / f"{sid}.json"
            if args.update:
                expected_path.parent.mkdir(parents=True, exist_ok=True)
                expected_path.write_text(canonical + "\n", encoding="utf-8")
                print(f"{sid}: expected frozen")
                continue

            if not expected_path.exists():
                failures.append(f"{sid}: expected JSON missing")
                continue
            frozen = expected_path.read_text(encoding="utf-8").rstrip("\n")
            if frozen != canonical:
                failures.append(f"{sid}: output differs from frozen expected JSON")
                continue
            sm = metrics.scenario_metrics(mod.NAME, doc, mod.METRICS)
            per_scenario.append(sm)
            print(f"{sid}: PASS "
                  f"(recall {sm['claim_recall']['hit']}/{sm['claim_recall']['expected']}, "
                  f"suppression {sm['stale_suppression']['suppressed']}/{sm['stale_suppression']['expected']}, "
                  f"conflicts {sm['conflict_surface']['surfaced']}/{sm['conflict_surface']['expected']})")

    if args.determinism_replay:
        if failures:
            print("DETERMINISM REPLAY: FAIL")
            for f in failures:
                print("  ", f)
            return 1
        print("DETERMINISM REPLAY: PASS (all scenarios byte-identical across runs)")
        return 0

    if args.update:
        print("expected JSON frozen; rerun without --update to verify")
        return 0

    # provenance completeness: every scenario graph re-checks invariants,
    # whose first check is provenance completeness
    provenance_ok = invariant_ok
    report = {
        "benchmark": "veritas-memory-graph v0.1 M01-M14",
        "scenarios": {m["scenario"]: m for m in per_scenario},
        "metrics": metrics.aggregate(per_scenario, invariant_ok, provenance_ok),
        "invariants_ok": invariant_ok,
        "failures": failures,
    }
    print()
    for name, m in report["metrics"].items():
        print(f"{name}: {m['value']:.4f}")
    if failures:
        print()
        print("BENCHMARK: FAIL")
        for f in failures:
            print("  ", f)
        return 1
    print()
    print("BENCHMARK: PASS (M01-M14)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

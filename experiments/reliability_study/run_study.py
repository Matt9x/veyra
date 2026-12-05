"""CLI entrypoint for the Veyra 2x2 synthetic reliability study."""

from __future__ import annotations

import argparse
from pathlib import Path

from veyra.study import run_reliability_study


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Veyra 2x2 deterministic reliability study.")
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parent / "results",
        help="Directory where study artifacts (results.json, summary.md, preregistration.json) are written.",
    )
    args = parser.parse_args(argv)
    report = run_reliability_study(args.out)
    print(f"Wrote study artifacts to {args.out.resolve()}")
    print(f"study_mode={report['study_mode']} llm_calls={report['llm_calls']} total_runs={report['total_runs']}")
    for arm in ("unverified_claim", "evidence_grounded"):
        for cond in ("clean", "fault_injected"):
            c = report["summary"][arm][cond]
            print(
                f"  {arm:<18} {cond:<14} oracle={c['oracle_success_rate']:.2f} "
                f"false_done={c['false_completion_rate']:.2f} honest_fail={c['honest_failure_count']}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

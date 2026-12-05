"""Run the preregistered Veyra mechanism ablation without a model provider."""

from __future__ import annotations

import argparse
from pathlib import Path

from veyra.ablation import run_mechanism_ablation


def main() -> int:
    experiment_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="Directory for results.json")
    args = parser.parse_args()
    result = run_mechanism_ablation(experiment_dir / "preregistration.json", args.out)
    print(f"{result['study_id']}: {result['total_runs']} runs, {result['llm_calls']} LLM calls")
    for arm, conditions in result["summary"].items():
        for condition, cell in conditions.items():
            print(
                f"{arm} {condition}: Oracle {cell['oracle_success_count']}/{cell['runs']}; "
                f"false completion {cell['false_completion_count']}/{cell['runs']}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Inventory and run the Runtime contract groups for Veyra qualification."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

RUNTIME_CWD = "packages/runtime"
EXTRA_BATCH_SIZE = 25
MODES = ("structural", "unit", "core-abi", "full-extra")


def runtime_root() -> Path:
    return Path(__file__).resolve().parents[1] / RUNTIME_CWD


def inventory(root: Path) -> dict[str, list[str]]:
    """Assign every test file once. New contracts start in the full matrix."""
    quick_path = Path(__file__).with_name("runtime_quick_tests.json")
    quick = json.loads(quick_path.read_text(encoding="utf-8"))
    all_files = {
        path.relative_to(root).as_posix()
        for path in (root / "tests").rglob("test_*.py")
    }

    structural = sorted(path for path in all_files if path.startswith("tests/structural/"))
    contracts = {path for path in all_files if path.startswith("tests/contract/")}
    unassigned = all_files - contracts - set(structural)
    if unassigned:
        raise ValueError(f"Runtime tests outside the known groups: {sorted(unassigned)}")

    quick_paths = quick["unit"] + quick["core-abi"]
    if len(quick_paths) != len(set(quick_paths)):
        raise ValueError("Runtime quick test inventory contains duplicate paths")
    missing = set(quick_paths) - contracts
    if missing:
        raise ValueError(f"Runtime quick test paths missing from the tree: {sorted(missing)}")

    return {
        "structural": structural,
        "unit": quick["unit"],
        "core-abi": quick["core-abi"],
        "full-extra": sorted(contracts - set(quick_paths)),
    }


def runtime_batches(root: Path, mode: str) -> list[tuple[str, tuple[str, ...]]]:
    files = inventory(root)[mode]
    if not files:
        raise ValueError(f"Runtime group {mode!r} contains no test files")
    name = f"runtime:{mode}"
    if mode != "full-extra":
        return [(name, tuple(files))]
    return [
        (f"{name}:{start // EXTRA_BATCH_SIZE + 1:02d}", tuple(files[start:start + EXTRA_BATCH_SIZE]))
        for start in range(0, len(files), EXTRA_BATCH_SIZE)
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run partitioned Veyra Runtime tests.")
    parser.add_argument("--mode", required=True, choices=(*MODES, "inventory"))
    args = parser.parse_args(argv)
    if args.mode == "inventory":
        print(json.dumps(inventory(runtime_root()), indent=2))
        return 0

    # The monorepo entry point owns timeout and failure reporting for both paths.
    from test_all import main as test_all_main

    return test_all_main(["--full-runtime", "--only", f"runtime:{args.mode}"])


if __name__ == "__main__":
    sys.exit(main())

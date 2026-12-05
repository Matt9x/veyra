"""Inventory and run the Runtime contract groups for Veyra qualification."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

RUNTIME_CWD = "packages/runtime"
BATCH_SIZES = {"core-abi": 5, "full-extra": 6}
ISOLATED_RECOVERY_TEST = "tests/contract/test_gap_g01_model_recovery.py"
MODES = ("structural", "unit", "core-abi", "full-extra")


def runtime_root() -> Path:
    return Path(__file__).resolve().parents[1] / RUNTIME_CWD


def discover_test_files(root: Path) -> set[str]:
    return {
        path.relative_to(root).as_posix()
        for pattern in ("test_*.py", "*_test.py")
        for path in (root / "tests").rglob(pattern)
    }


def inventory(root: Path) -> dict[str, list[str]]:
    """Assign every test file once. New contracts start in the full matrix."""
    quick_path = Path(__file__).with_name("runtime_quick_tests.json")
    quick = json.loads(quick_path.read_text(encoding="utf-8"))
    all_files = discover_test_files(root)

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


def test_batches(
    name: str, files: list[str], *, size: int | None = None
) -> list[tuple[str, tuple[str, ...]]]:
    if not files:
        raise ValueError(f"Test group {name!r} contains no test files")
    if size is None:
        return [(name, tuple(files))]
    return [
        (f"{name}:{start // size + 1:02d}", tuple(files[start:start + size]))
        for start in range(0, len(files), size)
    ]


def runtime_batches(root: Path, mode: str) -> list[tuple[str, tuple[str, ...]]]:
    batches = test_batches(f"runtime:{mode}", inventory(root)[mode], size=BATCH_SIZES.get(mode))
    if mode != "full-extra":
        return batches

    expanded = []
    extra_parts = []
    for label, paths in batches:
        if ISOLATED_RECOVERY_TEST not in paths:
            expanded.append((label, paths))
            continue
        # Real peer/restart tests need a deadline independent of their neighbors.
        # Append the extra parts so existing batches retain their shard assignment.
        index = paths.index(ISOLATED_RECOVERY_TEST)
        boundaries = (paths[:index], paths[index:index + 1], paths[index + 1:])
        first, *rest = (part for part in boundaries if part)
        expanded.append((label, first))
        extra_parts.extend(
            (f"{label}:{suffix}", part)
            for suffix, part in zip(("b", "c"), rest)
        )
    return expanded + extra_parts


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

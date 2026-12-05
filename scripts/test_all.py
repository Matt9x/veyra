"""Run isolated per-package and cross-package test suites across the Veyra monorepo."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class SuiteSpec:
    name: str
    cwd: str
    cmd: tuple[str, ...]
    timeout_s: int = 180
    fast_skip: bool = False


SUITES: tuple[SuiteSpec, ...] = (
    SuiteSpec(
        name="memory-graph:unittest",
        cwd="packages/memory-graph",
        cmd=(sys.executable, "-m", "unittest", "discover", "-s", "tests"),
    ),
    SuiteSpec(
        name="memory-graph:pytest",
        cwd="packages/memory-graph",
        cmd=(sys.executable, "-m", "pytest", "-q"),
    ),
    SuiteSpec(
        name="memory-graph:benchmarks",
        cwd="packages/memory-graph",
        cmd=(sys.executable, "benchmarks/runner.py", "--determinism-replay"),
    ),
    SuiteSpec(
        name="memory-graph:acceptance-scan",
        cwd="packages/memory-graph",
        cmd=(sys.executable, "tools/acceptance_scan.py"),
    ),
    SuiteSpec(
        name="retrieval-policy:pytest",
        cwd="packages/retrieval-policy",
        cmd=(sys.executable, "-m", "pytest", "-q"),
    ),
    SuiteSpec(
        name="skillforge:pytest",
        cwd="packages/skillforge",
        cmd=(sys.executable, "-m", "pytest", "-q"),
    ),
    SuiteSpec(
        name="toolbridge:pytest",
        cwd="packages/toolbridge",
        cmd=(sys.executable, "-m", "pytest", "-q"),
        timeout_s=240,
    ),
    SuiteSpec(
        name="model-cache:pytest",
        cwd="packages/model-cache",
        cmd=(sys.executable, "-m", "pytest", "-q"),
        timeout_s=240,
        fast_skip=True,
    ),
    SuiteSpec(
        name="benchmark:pytest",
        cwd="packages/benchmark",
        cmd=(sys.executable, "-m", "pytest", "-q"),
    ),
    SuiteSpec(
        name="core:pytest",
        cwd="packages/core",
        cmd=(sys.executable, "-m", "pytest", "-q"),
        timeout_s=600,
    ),
    SuiteSpec(
        name="runtime:structural",
        cwd="packages/runtime",
        cmd=(sys.executable, "../../scripts/run_runtime_tests.py", "--mode", "structural"),
        timeout_s=180,
    ),
    SuiteSpec(
        name="runtime:unit",
        cwd="packages/runtime",
        cmd=(sys.executable, "../../scripts/run_runtime_tests.py", "--mode", "unit"),
        timeout_s=300,
    ),
    SuiteSpec(
        name="runtime:core-abi",
        cwd="packages/runtime",
        cmd=(sys.executable, "../../scripts/run_runtime_tests.py", "--mode", "core-abi"),
        timeout_s=720,
        fast_skip=True,
    ),
    SuiteSpec(
        name="integration:pytest",
        cwd=".",
        cmd=(sys.executable, "-m", "pytest", "-q", "tests/integration"),
        timeout_s=180,
    ),
)

FULL_RUNTIME_SUITE = SuiteSpec(
    name="runtime:full-extra",
    cwd="packages/runtime",
    cmd=(sys.executable, "../../scripts/run_runtime_tests.py", "--mode", "full-extra"),
    timeout_s=1800,
    fast_skip=True,
)


def repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def run_suite(spec: SuiteSpec, root: Path) -> dict:
    cwd = (root / spec.cwd).resolve()
    env = os.environ.copy()
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    env["PYTHONUTF8"] = "1"
    env.pop("PYTHONPATH", None)

    started = time.monotonic()
    if not cwd.is_dir():
        return {
            "name": spec.name,
            "cwd": spec.cwd,
            "status": "SKIP_MISSING_DIR",
            "returncode": 0,
            "duration_s": 0.0,
            "summary": "directory not yet populated",
        }

    # Check if there are any test files for pytest suites before invoking pytest
    if spec.cmd[1:3] == ("-m", "pytest"):
        test_target = cwd / "tests"
        if spec.name == "integration:pytest":
            test_target = root / "tests" / "integration"
        if not test_target.is_dir() or not any(test_target.rglob("test_*.py")):
            return {
                "name": spec.name,
                "cwd": spec.cwd,
                "status": "SKIP_EMPTY",
                "returncode": 0,
                "duration_s": 0.0,
                "summary": "no tests present",
            }

    try:
        proc = subprocess.run(
            list(spec.cmd),
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=spec.timeout_s,
        )
    except subprocess.TimeoutExpired:
        elapsed = round(time.monotonic() - started, 2)
        return {
            "name": spec.name,
            "cwd": spec.cwd,
            "status": "TIMEOUT",
            "returncode": 124,
            "duration_s": elapsed,
            "summary": f"timed out after {spec.timeout_s}s",
        }

    elapsed = round(time.monotonic() - started, 2)
    output_lines = [line.strip() for line in (proc.stdout + "\n" + proc.stderr).splitlines() if line.strip()]
    summary = output_lines[-1] if output_lines else ""
    status = "PASS" if proc.returncode == 0 else "FAIL"
    if proc.returncode != 0:
        print(f"\n--- {spec.name} OUTPUT (rc={proc.returncode}) ---", flush=True)
        for line in output_lines[-40:]:
            print(line, flush=True)
    return {
        "name": spec.name,
        "cwd": spec.cwd,
        "status": status,
        "returncode": proc.returncode,
        "duration_s": elapsed,
        "summary": summary,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run isolated Veyra test suites.")
    parser.add_argument("--fast", action="store_true", help="Skip heavy multi-process concurrency suites.")
    parser.add_argument("--full-runtime", action="store_true", help="Also run all remaining Runtime subprocess contract batches.")
    parser.add_argument("--only", action="append", default=[], help="Filter suites by substring.")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional path to write JSON summary.")
    args = parser.parse_args(argv)

    root = repo_root()
    results = []
    any_failed = False

    suites = list(SUITES)
    if args.full_runtime:
        suites.insert(-1, FULL_RUNTIME_SUITE)

    for spec in suites:
        if args.only and not any(tok in spec.name for tok in args.only):
            continue
        if args.fast and spec.fast_skip:
            continue
        res = run_suite(spec, root)
        results.append(res)
        print(f"[{res['status']}] {res['name']} ({res['duration_s']}s) :: {res['summary']}", flush=True)
        if res["status"] in ("FAIL", "TIMEOUT"):
            any_failed = True

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(results, indent=2), encoding="utf-8")

    return 1 if any_failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

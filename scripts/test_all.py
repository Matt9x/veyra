"""Run isolated per-package and cross-package test suites across the Veyra monorepo."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from run_runtime_tests import MODEL_RECOVERY_TEST, MODES, RUNTIME_CWD, discover_test_files, runtime_batches, test_batches
from qualification_process import run_test_process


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
        cmd=(sys.executable, "-m", "pytest", "-ra", "--color=no"),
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
        cmd=(sys.executable, "-m", "pytest", "-ra", "--color=no"),
    ),
    SuiteSpec(
        name="skillforge:pytest",
        cwd="packages/skillforge",
        cmd=(sys.executable, "-m", "pytest", "-ra", "--color=no"),
    ),
    SuiteSpec(
        name="toolbridge:pytest",
        cwd="packages/toolbridge",
        cmd=(sys.executable, "-m", "pytest", "-ra", "--color=no"),
        timeout_s=240,
    ),
    SuiteSpec(
        name="model-cache:pytest",
        cwd="packages/model-cache",
        cmd=(sys.executable, "-m", "pytest", "-ra", "--color=no"),
        timeout_s=240,
        fast_skip=True,
    ),
    SuiteSpec(
        name="benchmark:pytest",
        cwd="packages/benchmark",
        cmd=(sys.executable, "-m", "pytest", "-ra", "--color=no"),
    ),
    SuiteSpec(
        name="integration:pytest",
        cwd=".",
        cmd=(sys.executable, "-m", "pytest", "-ra", "--color=no", "tests/integration"),
        timeout_s=360,
    ),
)

TIMEOUTS = {"structural": 180, "unit": 300, "core-abi": 420, "full-extra": 420}
PYTEST_COUNT = re.compile(r"(\d+) (passed|failed|skipped|deselected|xfailed|xpassed|errors?)")


def core_specs(root: Path) -> list[SuiteSpec]:
    cwd = "packages/core"
    # Core batches include real fixture subprocesses. Keep Windows batches below the same timeout.
    batch_size = 12 if sys.platform == "win32" else 25
    return [
        SuiteSpec(
            name=name,
            cwd=cwd,
            cmd=(sys.executable, "-m", "pytest", "-ra", "--color=no", *paths),
            timeout_s=420,
        )
        for name, paths in test_batches("core:pytest", sorted(discover_test_files(root / cwd)), size=batch_size)
    ]


def runtime_specs(root: Path, full_runtime: bool) -> list[SuiteSpec]:
    runtime = root / RUNTIME_CWD
    modes = MODES if full_runtime else MODES[:-1]
    return [
        SuiteSpec(
            name=name,
            cwd=RUNTIME_CWD,
            cmd=(sys.executable, "-m", "pytest", "-ra", "--color=no", *files),
            timeout_s=(
                660 if sys.platform == "win32" and files == (MODEL_RECOVERY_TEST,)
                else TIMEOUTS[mode]
            ),
            fast_skip=mode in {"core-abi", "full-extra"},
        )
        for mode in modes
        for name, files in runtime_batches(runtime, mode)
    ]


def repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def run_suite(spec: SuiteSpec, root: Path, log_dir: Path | None) -> dict:
    cwd = (root / spec.cwd).resolve()
    env = os.environ.copy()
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    env["PYTHONUTF8"] = "1"
    env.pop("PYTHONPATH", None)
    env.pop("PYTEST_ADDOPTS", None)

    started = time.monotonic()
    try:
        returncode, output = run_test_process(spec.cmd, cwd, env, spec.timeout_s)
    except OSError as exc:
        returncode, output = 1, str(exc)
    elapsed = round(time.monotonic() - started, 2)

    lines = [line.strip() for line in output.splitlines() if line.strip()]
    counts = {}
    if spec.cmd[1:3] == ("-m", "pytest"):
        summary = next((line for line in reversed(lines) if PYTEST_COUNT.match(line.strip("= "))), "")
        counts = {name.rstrip("s") if name == "errors" else name: int(count)
                  for count, name in PYTEST_COUNT.findall(summary)}
    else:
        summary = lines[-1] if lines else ""
        for line in lines:
            match = re.fullmatch(r"Ran (\d+) tests? in .+s", line)
            if match:
                counts["unittest_ran"] = int(match.group(1))
                break

    if returncode == 124:
        status = "TIMEOUT"
        summary = f"timed out after {spec.timeout_s}s"
    elif returncode:
        status = "FAIL"
    else:
        status = "PASS"

    if log_dir is not None:
        log_file = log_dir / f"{spec.name.replace(':', '-')}.log"
        log_file.write_text(output, encoding="utf-8")

    if returncode:
        print(f"\n--- {spec.name} OUTPUT (rc={returncode}) ---", flush=True)
        if log_dir is None:
            print(output, flush=True)
        else:
            print("\n".join(lines[-40:]), flush=True)
    return {
        "name": spec.name,
        "cwd": spec.cwd,
        "status": status,
        "returncode": returncode,
        "duration_s": elapsed,
        "summary": summary,
        "counts": counts,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run isolated Veyra test suites.")
    parser.add_argument("--fast", action="store_true", help="Skip heavy multi-process concurrency suites.")
    parser.add_argument("--full-runtime", action="store_true", help="Also run all remaining Runtime subprocess contract batches.")
    parser.add_argument("--only", action="append", default=[], help="Filter suites by substring.")
    parser.add_argument("--runtime-shard", help="Run only shard INDEX/TOTAL of the extended Runtime batches.")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional path to write JSON summary.")
    parser.add_argument("--log-dir", type=Path, help="Keep combined output for every batch.")
    args = parser.parse_args(argv)
    if args.fast and args.full_runtime:
        parser.error("--fast and --full-runtime are mutually exclusive")
    if args.log_dir is not None:
        args.log_dir.mkdir(parents=True, exist_ok=True)

    root = repo_root()
    results = []
    any_failed = False

    if args.runtime_shard:
        try:
            index, total = map(int, args.runtime_shard.split("/"))
        except ValueError:
            parser.error("--runtime-shard expects INDEX/TOTAL")
        if not args.full_runtime or not 1 <= index <= total:
            parser.error("--runtime-shard requires --full-runtime and 1 <= INDEX <= TOTAL")
        extended = [
            spec for spec in runtime_specs(root, full_runtime=True)
            if spec.name.startswith("runtime:full-extra:")
        ]
        suites = extended[index - 1::total]
    else:
        suites = [*SUITES[:-1], *core_specs(root), *runtime_specs(root, args.full_runtime), SUITES[-1]]

    for spec in suites:
        if args.only and not any(tok in spec.name for tok in args.only):
            continue
        if args.fast and spec.fast_skip:
            continue
        res = run_suite(spec, root, args.log_dir)
        results.append(res)
        print(f"[{res['status']}] {res['name']} ({res['duration_s']}s) :: {res['summary']}", flush=True)
        if res["status"] in ("FAIL", "TIMEOUT"):
            any_failed = True

    if not results:
        parser.error("no test suite matched the requested filters")

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(results, indent=2), encoding="utf-8")

    return 1 if any_failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

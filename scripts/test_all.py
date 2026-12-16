"""Run isolated per-package and cross-package test suites across the Veyra monorepo."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from dataclasses import dataclass, replace
from pathlib import Path

from qualification_process import run_test_process
from run_runtime_tests import (
    MODEL_RECOVERY_TEST,
    MODES,
    RUNTIME_CWD,
    discover_test_files,
    runtime_batches,
    test_batches,
)


@dataclass(frozen=True)
class SuiteSpec:
    name: str
    cwd: str
    cmd: tuple[str, ...]
    timeout_s: int = 180
    fast_skip: bool = False
    show_output: bool = False


def pytest_suite(
    name: str, cwd: str, *selectors: str, timeout_s: int = 180, show_output: bool = False
) -> SuiteSpec:
    report = "-raP" if show_output else "-ra"
    return SuiteSpec(
        name, cwd, (sys.executable, "-m", "pytest", report, "--color=no", *selectors),
        timeout_s, show_output=show_output,
    )


CORE_CI_SUITES = (
    pytest_suite(
        "core:authority", "packages/core",
        "tests/test_upg1_task_admission.py",
        "tests/test_upg1_durable_authority.py",
        "tests/test_upg1_checked_evidence.py",
        "tests/test_tool_authority_preflight.py",
    ),
    pytest_suite(
        "runtime:authority", RUNTIME_CWD,
        "tests/contract/test_upg1_abi_compatibility.py",
        "tests/contract/test_r22_authorization_binding.py",
        "tests/contract/test_r7_provider_adapter.py",
    ),
    pytest_suite(
        "memory-graph:representative", "packages/memory-graph",
        "tests/test_lifecycle.py", "tests/test_retrieval.py",
    ),
    pytest_suite(
        "retrieval-policy:representative", "packages/retrieval-policy",
        "tests/test_semantics.py", "tests/test_adversarial.py",
    ),
    pytest_suite(
        "skillforge:representative", "packages/skillforge",
        "tests/test_acceptance_gate.py", "tests/test_evidence_identity.py",
    ),
    pytest_suite(
        "toolbridge:representative", "packages/toolbridge",
        "tests/test_m2_normalization.py", "tests/test_m6_closure.py",
    ),
    pytest_suite(
        "model-cache:representative", "packages/model-cache",
        "tests/test_request_identity.py", "tests/test_negative_controls.py",
    ),
    pytest_suite(
        "bench:representative", "packages/benchmark",
        "tests/test_fault_determinism.py", "tests/test_scorer_independence_negative.py",
    ),
    pytest_suite(
        "integration:core-ci", ".",
        "tests/integration/test_core_runtime_abi_v05.py",
        "tests/integration/test_veyra_cli_and_demo.py",
        "tests/integration/test_research_integrity.py",
        "tests/integration/test_native_runtime_demo.py",
        "tests/integration/test_coding_agent_alpha.py",
        "tests/integration/test_install_all.py",
        "tests/integration/test_live_model_example.py",
        timeout_s=240,
    ),
)

# File selectors transfer the entire module. Node selectors transfer only those tests.
# The Windows Extended workflow reads the same selectors when excluding these tests.
WINDOWS_ISOLATION_SUITES = (
    pytest_suite(
        "core:windows-process-ownership", "packages/core",
        "tests/test_p1_process_tree.py",
        "tests/test_upg0_run_code_process_tree.py",
        "tests/test_upg0_declared_execution_crash.py",
        timeout_s=420,
    ),
    pytest_suite(
        "runtime:windows-appcontainer", RUNTIME_CWD,
        "tests/contract/test_g03_process_isolation.py",
        "tests/contract/test_gap_g19_extension_lifecycle.py"
        "::test_extension_container_owns_pipes_and_cannot_write_outside_results",
        "tests/contract/test_gap_g19_extension_lifecycle.py"
        "::test_advisory_hook_isolation_refuses_raw_or_unbounded_output",
        "tests/contract/test_gap_g19_extension_lifecycle.py"
        "::test_advisory_hook_does_not_launch_on_disabled_or_changed_supply",
        timeout_s=420,
        show_output=True,
    ),
    pytest_suite(
        "runtime:windows-owned-transport", RUNTIME_CWD,
        "tests/contract/test_gap_g19_extension_lifecycle.py"
        "::test_formal_mcp_catalog_call_through_daily_host",
        "tests/contract/test_native_mcp_desktop_e2e.py",
        timeout_s=420,
        show_output=True,
    ),
    pytest_suite(
        "runtime:windows-job-lifecycle", RUNTIME_CWD,
        "tests/contract/test_upg3_abnormal_exit_job_containment.py",
        "tests/contract/test_upg3_job_shutdown_wiring.py",
        "tests/contract/test_native_lifecycle_bridge.py"
        "::test_windows_natural_exit_before_deadline_with_late_owner_poll_is_complete",
        "tests/contract/test_native_lifecycle_bridge.py"
        "::test_windows_exited_parent_with_live_descendant_still_times_out",
        timeout_s=420,
    ),
)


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


def without_windows_isolation(spec: SuiteSpec) -> SuiteSpec | None:
    """Keep the Windows Extended batch off the dedicated Windows Isolation selectors."""
    if spec.cwd not in {"packages/core", RUNTIME_CWD}:
        return spec
    # Core/Runtime qualification batches use the same pytest command prefix.
    prefix, paths = spec.cmd[:5], spec.cmd[5:]
    owned = tuple(
        selector for suite in WINDOWS_ISOLATION_SUITES if suite.cwd == spec.cwd
        for selector in suite.cmd[5:]
    )
    remaining = tuple(path for path in paths if path not in owned)
    if not remaining:
        return None
    deselect = tuple(
        f"--deselect={selector}" for selector in owned
        if "::" in selector and selector.split("::", 1)[0] in remaining
    )
    return replace(spec, cmd=(*prefix, *remaining, *deselect))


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
        if not returncode and not spec.show_output:
            for line in lines:
                if line.startswith(("SKIPPED [", "XFAIL ", "XPASS ")):
                    print(f"[{spec.name}] {line}", flush=True)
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

    if returncode or spec.show_output:
        print(f"\n--- {spec.name} OUTPUT (rc={returncode}) ---", flush=True)
        if log_dir is None or not returncode:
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
    profiles = parser.add_mutually_exclusive_group()
    profiles.add_argument("--core-ci", action="store_true", help="Run the bounded daily test set.")
    profiles.add_argument(
        "--windows-isolation", action="store_true", help="Run the Windows isolation test set."
    )
    profiles.add_argument(
        "--fast", action="store_true",
        help="Skip Model Cache and Core–Runtime seam batches. Other normal suites still run.",
    )
    profiles.add_argument(
        "--full-runtime", action="store_true",
        help="Also run all remaining Runtime subprocess contract batches.",
    )
    parser.add_argument(
        "--exclude-windows-isolation", action="store_true",
        help="In Windows Extended qualification, omit tests owned by Windows Isolation.",
    )
    parser.add_argument("--only", action="append", default=[], help="Filter suites by substring.")
    parser.add_argument("--runtime-shard", help="Run only shard INDEX/TOTAL of the extended Runtime batches.")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional path to write JSON summary.")
    parser.add_argument("--log-dir", type=Path, help="Keep combined output for every batch.")
    args = parser.parse_args(argv)
    if args.exclude_windows_isolation and (args.core_ci or args.windows_isolation or args.fast):
        parser.error("--exclude-windows-isolation is only for Extended qualification")
    if (args.windows_isolation or args.exclude_windows_isolation) and sys.platform != "win32":
        parser.error("Windows Isolation partitioning requires Windows")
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
    elif args.core_ci:
        suites = CORE_CI_SUITES
    elif args.windows_isolation:
        suites = WINDOWS_ISOLATION_SUITES
    else:
        suites = [*SUITES[:-1], *core_specs(root), *runtime_specs(root, args.full_runtime), SUITES[-1]]

    if args.exclude_windows_isolation:
        print("Windows isolation tests are assigned to Windows Isolation Qualification.", flush=True)
        suites = [selected for suite in suites if (selected := without_windows_isolation(suite))]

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

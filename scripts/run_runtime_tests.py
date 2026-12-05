"""Run Runtime test suites in partitioned modes without exceeding CLI limits."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

os.environ.setdefault("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
os.environ.setdefault("PYTHONUTF8", "1")

import pytest  # noqa: E402

CORE_ABI_FILES: tuple[str, ...] = (
    "test_upg1_abi_compatibility.py",
    "test_upg1_session_v05_composition.py",
    "test_r9_c2r2c_real_core_client.py",
    "test_r9_c2r2d_cross_boundary.py",
    "test_r9_c3_finish.py",
    "test_r9_c3a_task_authority.py",
    "test_r9_c3b_lease.py",
    "test_r9_c3c_obligations.py",
    "test_r9_core_abi_boundary.py",
    "test_r125_d8_restart_reattach.py",
    "test_upg3_native_approval.py",
    "test_upg3_core_budget_wiring.py",
    "test_upg3_native_verification_dispatch.py",
    "test_process_scope_guard.py",
    "test_native_edit_journal.py",
    "test_d6a_recovery_token.py",
    "test_di0_backend.py",
)

LEGACY_ONLY_FILES: frozenset[str] = frozenset({"test_upg1_native_client.py"})

SUBPROCESS_MARKERS: tuple[str, ...] = (
    "RealCoreClient",
    "build_production_core_client",
    "IntegratedDesktopFacade",
    "NativeDesktopBackend",
    "CORE_ROOT",
    "zr_abi",
    "subprocess",
    "native_cli",
    "desktop.backend",
    "workspace_registry_path",
    "load_native_backend",
    "DesktopService",
    "wait_snapshot",
    "ThreadingHTTPServer",
    "HTTPServer",
    "native_files",
    "make_session",
    "test_upg1_session_v05_composition",
    "test_upg2_native_model_v2",
    "test_upg4_session_composition",
    "test_shutdown_owner_contract",
    "test_ra03_backend_provenance",
    "test_upg2_applied_controls",
    "core_root",
)


def runtime_root() -> Path:
    return Path(__file__).resolve().parents[1] / "packages" / "runtime"


def classify_contract_files(contract_dir: Path) -> tuple[list[str], list[str], list[str]]:
    core_abi_set = set(CORE_ABI_FILES)
    unit_files: list[str] = []
    core_abi_files: list[str] = []
    extra_files: list[str] = []

    for path in sorted(contract_dir.glob("test_*.py")):
        name = path.name
        rel = f"tests/contract/{name}"
        if name in core_abi_set:
            core_abi_files.append(rel)
            continue
        if name in LEGACY_ONLY_FILES:
            extra_files.append(rel)
            continue
        text = path.read_text(encoding="utf-8")
        if any(marker in text for marker in SUBPROCESS_MARKERS):
            extra_files.append(rel)
        else:
            unit_files.append(rel)

    return unit_files, core_abi_files, extra_files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run partitioned Veyra Runtime tests.")
    parser.add_argument(
        "--mode",
        required=True,
        choices=("structural", "unit", "core-abi", "full-extra"),
        help="Runtime test partition to execute.",
    )
    args = parser.parse_args(argv)

    root = runtime_root()
    os.chdir(root)
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))

    if args.mode == "structural":
        return int(pytest.main(["-q", "tests/structural"]))

    unit_files, core_abi_files, extra_files = classify_contract_files(root / "tests" / "contract")
    if args.mode == "unit":
        print(f"[runtime:unit] running {len(unit_files)} non-subprocess contract files", flush=True)
        return int(pytest.main(["-q", *unit_files]))

    if args.mode == "core-abi":
        print(f"[runtime:core-abi] running {len(core_abi_files)} Core-Runtime seam files", flush=True)
        return int(pytest.main(["-q", *core_abi_files]))

    # full-extra in batches of 25
    batch_size = 25
    total = len(extra_files)
    print(f"[runtime:full-extra] running {total} subprocess contract files in batches of {batch_size}", flush=True)
    for idx in range(0, total, batch_size):
        batch = extra_files[idx : idx + batch_size]
        print(f"[runtime:full-extra] batch {idx // batch_size + 1} ({len(batch)} files)", flush=True)
        rc = int(pytest.main(["-q", *batch]))
        if rc == 5:
            continue
        if rc != 0:
            return rc
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

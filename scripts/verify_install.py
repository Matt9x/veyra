"""Verify a Veyra installation using entry points from outside its source tree."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import sysconfig
from importlib.metadata import distribution
from importlib.resources import files
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
DISTRIBUTIONS = (
    "veyra-harness",
    "veyra-core",
    "veyra-runtime",
    "veyra-bench",
    "veyra-memory-graph",
    "veyra-retrieval-policy",
    "veyra-skillforge",
    "veyra-toolbridge",
    "veyra-model-cache",
)
RESOURCE_GROUPS = (
    ("core", "veritas", "resources", "system-*.md"),
    ("runtime", "zonghe_runtime", "abi", "core_schema.json"),
    ("skillforge", "veritas_skillforge", "_data", "fixtures.json"),
    ("model-cache", "zonghe_model_cache", "_contracts", "*.json"),
)
EXAMPLES = (
    "01_authority_separation.py",
    "02_fault_injection_bench.py",
    "03_research_modules.py",
)
HISTORICAL_LICENSE_FILES = {"LICENSE-PROPOSAL.md", "HISTORICAL-LICENSE-DECISION.md"}


def verify_metadata_and_resources(editable: bool) -> None:
    for name in DISTRIBUTIONS:
        package = distribution(name)
        license_files = {Path(path).name for path in package.metadata.get_all("License-File") or []}
        if license_files & HISTORICAL_LICENSE_FILES:
            raise RuntimeError(f"{name} declares the historical license decision as a license file")
        direct_url = json.loads(package.read_text("direct_url.json") or "{}")
        if direct_url.get("dir_info", {}).get("editable", False) != editable:
            raise RuntimeError(f"{name} does not match the expected installation mode")

    for directory, package, resource_dir, pattern in RESOURCE_GROUPS:
        original = ROOT / "packages" / directory / "src" / package / resource_dir
        candidates = sorted(original.glob(pattern))
        if not candidates:
            raise RuntimeError(f"No source resources matched {package}/{resource_dir}/{pattern}")
        for source in candidates:
            installed = files(package).joinpath(resource_dir, source.name)
            if installed.read_bytes() != source.read_bytes():
                raise RuntimeError(
                    f"Installed resource differs: {package}/{resource_dir}/{source.name}"
                )


def verify_demo_smoke(study_dir: Path) -> None:
    report = json.loads((study_dir / "results.json").read_bytes())
    if (
        report["study_mode"] != "SYNTHETIC_MECHANISM_VALIDATION"
        or report["llm_calls"] != 0
        or report["total_runs"] != 20
        or report["preregistration_verified"] is not True
    ):
        raise RuntimeError(
            "Offline demo did not report 20 preregistration-verified runs and zero model calls"
        )
    summary = report["summary"]
    grounded = summary["evidence_grounded"]
    if (
        grounded["clean"]["oracle_success_count"] != 5
        or grounded["clean"]["false_completion_count"] != 0
        or grounded["fault_injected"]["false_completion_count"] != 0
        or grounded["fault_injected"]["honest_failure_count"] != 1
        or summary["unverified_claim"]["fault_injected"]["false_completion_count"] == 0
    ):
        raise RuntimeError("Offline demo did not reproduce its outcome controls")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installation", choices=("editable", "wheel"))
    parser.add_argument(
        "--smoke", action="store_true", help="Verify the CLI and run one offline study."
    )
    args = parser.parse_args()

    python = Path(sys.executable)
    cli = Path(sysconfig.get_path("scripts")) / ("veyra.exe" if os.name == "nt" else "veyra")
    env = os.environ.copy()
    for name in (
        "PYTHONPATH",
        "PYTHONHOME",
        "VEYRA_CORE_ROOT",
        "VEYRA_RUNTIME_ROOT",
        "VEYRA_BENCHMARK_ROOT",
    ):
        env.pop(name, None)
    env["PYTHONUTF8"] = "1"

    with TemporaryDirectory(prefix="veyra-installed-") as temp:
        outside = Path(temp)
        if args.smoke:
            subprocess.run(
                [python, "-m", "pip", "check"], cwd=outside, env=env, check=True, timeout=60
            )
        probe = (
            "import runpy; "
            f"runpy.run_path({str(Path(__file__).resolve())!r})"
            f"['verify_metadata_and_resources']({args.installation == 'editable'!r})"
        )
        subprocess.run([python, "-c", probe], cwd=outside, env=env, check=True, timeout=60)
        commands = [
            [cli, "info"],
            [cli, "doctor"],
            [cli, "demo", "--out", outside / "study-1"],
        ]
        if not args.smoke:
            commands.extend(
                [
                    [cli, "demo", "--out", outside / "study-2"],
                    [python, "-m", "veyra.native_demo"],
                    *([python, ROOT / "examples" / name] for name in EXAMPLES),
                ]
            )
        for command in commands:
            subprocess.run(command, cwd=outside, env=env, check=True, timeout=240)
        verify_demo_smoke(outside / "study-1")
        if args.smoke:
            print(f"Smoke passed for {len(DISTRIBUTIONS)} {args.installation} packages.")
            return 0
        for name in ("results.json", "summary.md"):
            if (outside / "study-1" / name).read_bytes() != (
                outside / "study-2" / name
            ).read_bytes():
                raise RuntimeError(f"Study artifact varies across runs: {name}")
    print(
        f"Qualified {len(DISTRIBUTIONS)} {args.installation} installations and installed resources."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Unified command-line interface for the Veyra research harness."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

from veyra.harness import get_package_inventory, run_doctor
from veyra.study import run_reliability_study

CLI_VERSION = "0.1.0rc2"


def _cmd_info(args: argparse.Namespace) -> int:
    inventory = get_package_inventory()
    if args.json:
        print(json.dumps({"brand": "Veyra", "version": CLI_VERSION, "packages": inventory}, indent=2))
        return 0
    print(f"Veyra v{CLI_VERSION} — Autonomy, grounded in evidence.")
    print(f"{'Component':<24} {'Distribution':<24} {'Version':<10} {'Mode':<10} {'Namespace':<26} Maturity")
    print("-" * 115)
    for item in inventory:
        ver = item["version"] or "missing"
        print(
            f"{item['display_name']:<24} {item['distribution']:<24} {ver:<10} {item['install_mode']:<10} "
            f"{item['import_name']:<26} {item['maturity']}"
        )
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    report = run_doctor()
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ok"] else 1
    print(f"Veyra Doctor: {'PASS' if report['ok'] else 'FAIL'}")
    for key, val in report["paths"].items():
        print(f"  {key:<16}: {val}")
    for check in report["checks"]:
        mark = "PASS" if check["ok"] else "FAIL"
        print(f"  [{mark}] {check['name']}: {json.dumps(check['detail'])}")
    return 0 if report["ok"] else 1


def _cmd_demo(args: argparse.Namespace) -> int:
    if args.out is not None:
        report = run_reliability_study(Path(args.out))
    else:
        with tempfile.TemporaryDirectory(prefix="veyra-demo-") as tmp:
            report = run_reliability_study(Path(tmp))
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0
    print(f"Study mode: {report['study_mode']} (llm_calls={report['llm_calls']}, runs={report['total_runs']})")
    print(f"Preregistration verified: {report['preregistration_verified']}")
    for arm in ("unverified_claim", "evidence_grounded"):
        for cond in ("clean", "fault_injected"):
            c = report["summary"][arm][cond]
            print(
                f"  {arm:<18} {cond:<14} oracle_success={c['oracle_success_rate']:.2f} "
                f"false_completion={c['false_completion_rate']:.2f} "
                f"honest_failure={c['honest_failure_count']}"
            )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="veyra",
        description="Veyra — A Research Harness for Verifiable Autonomous Agents.",
    )
    parser.add_argument("--version", action="version", version=f"veyra {CLI_VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    info_p = sub.add_parser("info", help="Show installed Veyra packages and maturity tiers.")
    info_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    doc_p = sub.add_parser("doctor", help="Run live offline invariant and ABI checks.")
    doc_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    demo_p = sub.add_parser("demo", help="Run deterministic 2x2 synthetic reliability study.")
    demo_p.add_argument("--out", type=Path, default=None, help="Output directory for artifacts.")
    demo_p.add_argument("--json", action="store_true", help="Emit JSON output.")

    sub.add_parser("bench", help="Run VeyraBench tasks or import offline runs.")
    sub.add_parser("core", help="Use the Veyra Core and Native Runtime command interface.")
    sub.add_parser(
        "coding-alpha",
        help="Run Veyra Coding Agent Alpha on the pinned shortuuid historical bug.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw and raw[0] == "bench":
        from veritasbench.cli import main as bench_main

        return int(bench_main(raw[1:], prog="veyra bench"))
    if raw and raw[0] == "core":
        from veritas.cli import main as core_main

        return int(core_main(raw[1:], prog="veyra core"))
    if raw and raw[0] == "coding-alpha":
        from veyra.coding_alpha import main as coding_alpha_main

        return int(coding_alpha_main(raw[1:]))

    parser = build_parser()
    args = parser.parse_args(raw)
    if args.command == "info":
        return _cmd_info(args)
    if args.command == "doctor":
        return _cmd_doctor(args)
    if args.command == "demo":
        return _cmd_demo(args)
    parser.error(f"unknown command: {args.command}")
    return 2

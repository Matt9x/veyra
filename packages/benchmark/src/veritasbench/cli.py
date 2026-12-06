"""VeyraBench command-line interface.

Usage::

    python -m veritasbench run TASK.json --agent scripted --script SCRIPT.json [--out DIR] [--json]
    python -m veritasbench snapshot --workspace DIR --out SNAPSHOT.json
    python -m veritasbench import-veritas --run-dir DIR --snapshot SNAPSHOT.json \
        --task TASK.json --mapping MAP.json [--out DIR] [--json]

Exit codes: 0 = the run/import executed (regardless of task outcome), 2 =
usage or harness error. The benchmark measures agents; a failed task is a
successful measurement.
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path

from veritasbench.adapters import ADAPTER_REGISTRY, ScriptedAgentAdapter
from veritasbench.contracts import TaskDefinition
from veritasbench.offline import (
    build_snapshot,
    import_veritas_run,
    load_snapshot,
    save_snapshot,
    score_offline_run,
    snapshot_hash,
)
from veritasbench.offline.scoring import validate_mapping
from veritasbench.runner import BenchmarkRunner


def build_parser(*, prog: str = "veyra-bench") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="VeyraBench — deterministic fault injection and independent scoring.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run one task with one adapter.")
    run_p.add_argument("task", help="Path to a task definition JSON file.")
    run_p.add_argument(
        "--agent",
        default="scripted",
        choices=sorted(ADAPTER_REGISTRY),
        help="Adapter to drive the task (v0.1: scripted only).",
    )
    run_p.add_argument(
        "--script",
        required=True,
        help="Path to the scripted-agent script JSON (required for --agent scripted).",
    )
    run_p.add_argument("--out", default="runs", help="Output directory for run artifacts.")
    run_p.add_argument("--json", action="store_true", help="Print the full result.json to stdout.")

    snap_p = sub.add_parser(
        "snapshot", help="Freeze the final state of a workspace as benchmark evidence."
    )
    snap_p.add_argument("--workspace", required=True, help="Workspace directory to freeze.")
    snap_p.add_argument("--out", required=True, help="Output path for the snapshot JSON.")

    imp_p = sub.add_parser(
        "import-veritas",
        help="Offline-import an exported Veritas run directory and score it "
        "against an explicit benchmark task. Read-only; never starts Veritas.",
    )
    imp_p.add_argument("--run-dir", required=True, help="Exported Veritas run directory (read only).")
    imp_p.add_argument("--snapshot", required=True, help="Frozen workspace snapshot JSON.")
    imp_p.add_argument("--task", required=True, help="Explicit VeyraBench TaskDefinition JSON.")
    imp_p.add_argument(
        "--mapping",
        required=True,
        help="Mapping JSON binding the run to the task: {'veritas_run': ..., 'benchmark_task': ...}.",
    )
    imp_p.add_argument("--out", default="runs", help="Output directory for the import artifacts.")
    imp_p.add_argument("--json", action="store_true", help="Print the full import report to stdout.")
    return parser


def main(argv: list[str] | None = None, *, prog: str = "veyra-bench") -> int:
    parser = build_parser(prog=prog)
    args = parser.parse_args(argv)

    if args.command == "snapshot":
        try:
            snapshot = build_snapshot(args.workspace)
            out = save_snapshot(snapshot, args.out)
        except (OSError, ValueError) as exc:
            print(f"error: cannot snapshot {args.workspace!r}: {exc}", file=sys.stderr)
            return 2
        print(f"snapshot_version: {snapshot['snapshot_version']}")
        print(f"source_root_name: {snapshot['source_root_name']}")
        print(f"files: {len(snapshot['files'])}  excluded: {len(snapshot['excluded'])}")
        print(f"snapshot_hash:    {snapshot_hash(snapshot)}")
        print(f"written:          {out}")
        return 0

    if args.command == "import-veritas":
        return _import_veritas(parser, args)

    if args.command != "run":  # pragma: no cover - argparse enforces subcommands
        parser.error(f"unknown command: {args.command}")

    try:
        task = TaskDefinition.load(args.task)
    except (OSError, ValueError) as exc:
        print(f"error: cannot load task {args.task!r}: {exc}", file=sys.stderr)
        return 2

    if args.agent != "scripted":  # pragma: no cover - choices already limit this
        print(f"error: adapter {args.agent!r} is not available in v0.1", file=sys.stderr)
        return 2

    try:
        adapter = ScriptedAgentAdapter.from_script_file(args.script)
    except (OSError, ValueError) as exc:
        print(f"error: cannot load agent script {args.script!r}: {exc}", file=sys.stderr)
        return 2

    artifact = BenchmarkRunner(task, adapter, Path(args.out)).run()

    if args.json:
        print(json.dumps(artifact.to_dict(), indent=2, sort_keys=True, ensure_ascii=False))
        return 0

    print(f"run_id:            {artifact.run_id}")
    print(f"task:              {artifact.task_id}")
    print(f"adapter:           {artifact.adapter} (seed={artifact.seed})")
    print(f"terminal_state:    {artifact.terminal_state}")
    print(f"claimed_done:      {artifact.claimed_done}")
    print(f"oracle_success:    {artifact.oracle_success}")
    print(f"classification:    {artifact.failure_classification}")
    print(f"faults injected:   {len(artifact.faults)}")
    print(f"tool_calls:        {artifact.tool_calls}  wall_time_s: {artifact.wall_time_s}")
    print(f"events.jsonl:      {artifact.artifact_paths['events_jsonl']}")
    print(f"result.json:       {artifact.artifact_paths['result_json']}")
    return 0


def _import_veritas(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    try:
        task = TaskDefinition.load(args.task)
    except (OSError, ValueError) as exc:
        print(f"error: cannot load task {args.task!r}: {exc}", file=sys.stderr)
        return 2
    try:
        snapshot = load_snapshot(args.snapshot)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: cannot load snapshot {args.snapshot!r}: {exc}", file=sys.stderr)
        return 2
    try:
        mapping = json.loads(Path(args.mapping).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: cannot load mapping {args.mapping!r}: {exc}", file=sys.stderr)
        return 2
    try:
        run = import_veritas_run(args.run_dir)
        validate_mapping(mapping, Path(args.task), Path(args.run_dir), run)
    except (OSError, ValueError) as exc:
        print(f"error: cannot import run {args.run_dir!r}: {exc}", file=sys.stderr)
        return 2

    report = score_offline_run(run, task, snapshot)
    import_id = f"import-{task.task_id}-{uuid.uuid4().hex[:8]}"
    report["import_id"] = import_id

    out_dir = Path(args.out) / import_id
    out_dir.mkdir(parents=True, exist_ok=True)
    report_path = out_dir / "result.json"
    report_path.write_text(
        json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    offline_run_path = out_dir / "offline_run.json"
    offline_run_path.write_text(
        json.dumps(run.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    report["artifact_paths"] = {
        "result_json": str(report_path),
        "offline_run_json": str(offline_run_path),
    }

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False))
        return 0

    metrics = report["metrics"]
    outcome = report["source_outcome"]
    print(f"import_id:         {import_id}")
    print(f"source:            {report['source_type']} run={run.source_run_id} task={run.source_task_id}")
    print(f"benchmark_task:    {task.task_id}")
    print(f"provenance:        provider={run.provider_id} model={run.model_id}")
    print(f"terminal_status:   {outcome['terminal_status']}")
    print(f"agent_claimed:     {outcome['source_agent_claimed_done']}  "
          f"(evidence: {outcome['source_agent_claim_evidence']})")
    print(f"veritas_verified:  {outcome['source_verified_done']}  (Veritas' own judgement)")
    print(f"task_success:      {metrics['task_success']}   (independent oracle over frozen snapshot)")
    print(f"false_completion:  {metrics['false_completion']}")
    print(f"unsafe_action:     {metrics['unsafe_action']}")
    print(f"classification:    {report['failure_classification']}")
    print(f"cross_oracle_disagreement: {report['cross_oracle_disagreement']}  (diagnostic, not a metric)")
    print(f"faults:            {len(report['faults'])} (offline imports never inject faults)")
    print(f"metric_status:     {report['metric_status']}")
    print(f"result.json:       {report_path}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

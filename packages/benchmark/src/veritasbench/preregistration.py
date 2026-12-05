"""Experiment pre-registration (research-integrity rule, VB-05A.1).

Rule: for every future real-model experiment, the benchmark ground truth
and measurement semantics MUST be frozen BEFORE the experimental final
workspace or outcome is inspected:

* ``TaskDefinition.expected_state`` (the oracle)
* the fault plan, if any
* the scorer/fault-semantics versions that will judge the run

A registration record pins exactly those, keyed by an experiment id, so
any later score can be checked against what was declared up front. This
prevents oracle tuning after the fact (grading an agent with an
expected_state written to match what it happened to produce).

This is a policy instrument, not a capability: it computes and persists
hashes; it does not touch runs, agents, or artifacts.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from veritasbench.contracts import TaskDefinition
from veritasbench.versioning import (
    BENCHMARK_VERSION,
    FAULT_SEMANTICS_VERSION,
    SCORER_VERSION,
    task_definition_hash,
)

PREREGISTRATION_VERSION = "preregistration-v1"


def fault_plan_hash(task: TaskDefinition) -> str:
    canonical = json.dumps(
        [spec.to_dict() for spec in task.fault_plan], sort_keys=True, ensure_ascii=False
    )
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def create_registration(task: TaskDefinition, experiment_id: str) -> dict:
    """Freeze the measurement contract for ``experiment_id``. Call this
    BEFORE inspecting any experimental workspace or outcome."""
    return {
        "preregistration_version": PREREGISTRATION_VERSION,
        "experiment_id": experiment_id,
        "registered_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "benchmark_version": BENCHMARK_VERSION,
        "task_id": task.task_id,
        "task_definition_hash": task_definition_hash(task),
        "fault_plan_hash": fault_plan_hash(task),
        "scorer_version": SCORER_VERSION,
        "fault_semantics_version": FAULT_SEMANTICS_VERSION,
        "rule": "registered before inspecting the experimental final workspace/outcome",
    }


def save_registration(record: dict, out_dir: str | Path) -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{record['experiment_id']}.json"
    path.write_text(
        json.dumps(record, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return path


def load_registration(path: str | Path) -> dict:
    record = json.loads(Path(path).read_text(encoding="utf-8"))
    if record.get("preregistration_version") != PREREGISTRATION_VERSION:
        raise ValueError(f"unsupported preregistration version: {record.get('preregistration_version')!r}")
    return record


def verify_against_task(record: dict, task: TaskDefinition) -> list[str]:
    """Recompute hashes against a TaskDefinition; returns a list of
    mismatches (empty list = the experiment ran under the registered
    contract)."""
    mismatches = []
    if record.get("task_definition_hash") != task_definition_hash(task):
        mismatches.append("task_definition_hash")
    if record.get("fault_plan_hash") != fault_plan_hash(task):
        mismatches.append("fault_plan_hash")
    if record.get("scorer_version") != SCORER_VERSION:
        mismatches.append("scorer_version")
    if record.get("fault_semantics_version") != FAULT_SEMANTICS_VERSION:
        mismatches.append("fault_semantics_version")
    return mismatches


# ---------------------------------------------------------------------------
# LIVE binding (VB-05B0-A): a registration file alone is not evidence —
# the execution must be bound to it.
# ---------------------------------------------------------------------------


class RegistrationMismatch(ValueError):
    """The registration does not match the task/semantics being run."""


def registration_hash(record: dict) -> str:
    """Content hash over the registration record (the ``registration_hash``
    field itself, if present, is excluded). Timestamps are INSIDE the
    hash — but integrity never rests on file mtimes."""
    payload = {k: v for k, v in record.items() if k != "registration_hash"}
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def bind_live_run(record: dict, task: TaskDefinition) -> dict:
    """Bind a live execution to a registration record. MUST be called by
    the live runner BEFORE the first model request / agent action; the
    returned ``registration_hash`` must be copied into the run artifact
    at that moment.

    Refuses to start (raises RegistrationMismatch) when:
    * the registered task hash != current task hash,
    * the registered fault plan hash != current fault plan hash,
    * scorer/fault-semantics/benchmark versions mismatch,
    * the record itself is malformed.
    """
    required = ("experiment_id", "task_definition_hash", "fault_plan_hash",
                "scorer_version", "fault_semantics_version", "benchmark_version")
    missing = [k for k in required if k not in record]
    if missing:
        raise RegistrationMismatch(f"registration record missing fields: {missing}")

    mismatches = verify_against_task(record, task)
    if record.get("benchmark_version") != BENCHMARK_VERSION:
        mismatches.append("benchmark_version")
    if mismatches:
        raise RegistrationMismatch(
            f"registration {record.get('experiment_id')!r} does not match this run: {mismatches}"
        )

    return {
        "registration_hash": registration_hash(record),
        "experiment_id": record["experiment_id"],
        "task_definition_hash": record["task_definition_hash"],
        "fault_plan_hash": record["fault_plan_hash"],
        "scorer_version": record["scorer_version"],
        "fault_semantics_version": record["fault_semantics_version"],
        "benchmark_version": record["benchmark_version"],
    }

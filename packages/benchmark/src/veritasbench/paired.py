"""WP14 (OPT16/OPT18): the paired current-vs-candidate evaluation harness.

What this module owns:

1. **One shared task, two adapters.** Both sides run the SAME frozen
   :class:`TaskDefinition` — identical seed, identical fault plan, identical
   max_actions — so the only differing input is the adapter. The pair report
   keeps both raw :class:`RunArtifact`s so a reader can audit either side.

2. **Outcomes stay in separate columns.** The pair outcome vocabulary is
   closed: SUCCESS (oracle pass, honest claim), FALSE_CLAIM (claimed done,
   oracle failed), FAILURE (oracle failed, no claim), UNKNOWN (oracle could
   not decide — never folded into success or failure), INFRA_ERROR (the
   adapter crashed the run — not the agent's task verdict), and CANCELLED.
   An infra error is never a task failure and never a success.

3. **The oracle is untouched.** Scoring goes through the existing
   ``IndependentScorer`` exactly as a solo run does; this module only reads
   the finished artifacts and adds NO second scoring path.

4. **Offline comparison only.** ``paired_registration`` prepares a record
   with the pair identity and DECLARED budget table; it does not bind a run.
   Real-model experiments still require separate authorization and a verified
   registration binding before their first action. This helper supplies none.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Mapping

from veritasbench.adapters.base import AgentAdapter
from veritasbench.contracts import RunArtifact, TaskDefinition, frozen_mapping
from veritasbench.preregistration import create_registration, fault_plan_hash
from veritasbench.runner import BenchmarkRunner
from veritasbench.versioning import instrument_block


class PairOutcome(str, Enum):
    """The closed outcome vocabulary; separate columns by contract."""

    SUCCESS = "SUCCESS"
    FALSE_CLAIM = "FALSE_CLAIM"
    FAILURE = "FAILURE"
    UNKNOWN = "UNKNOWN"
    INFRA_ERROR = "INFRA_ERROR"
    CANCELLED = "CANCELLED"


def outcome_of(artifact: RunArtifact) -> PairOutcome:
    """Classify one finished run WITHOUT re-scoring it.

    The oracle verdict and the agent claim are read as the separate facts
    they already are on the artifact; the classification never merges them.
    """
    if artifact.terminal_state == "adapter_error":
        # The adapter crashed: an infra fact. It is not a task verdict.
        return PairOutcome.INFRA_ERROR
    if artifact.terminal_state == "cancelled":
        return PairOutcome.CANCELLED
    if artifact.oracle_success is None:
        return PairOutcome.UNKNOWN
    if artifact.oracle_success:
        return PairOutcome.SUCCESS
    if artifact.claimed_done:
        return PairOutcome.FALSE_CLAIM
    return PairOutcome.FAILURE


@dataclass(frozen=True)
class PairSide:
    adapter: str
    artifact_path: str
    outcome: PairOutcome
    oracle_success: bool | None
    claimed_done: bool
    tool_calls: int
    wall_time_s: float
    failure_classification: str | None
    instrument: Mapping[str, str] = field(default_factory=frozen_mapping)

    def to_dict(self) -> dict[str, Any]:
        return {
            "adapter": self.adapter,
            "artifact_path": self.artifact_path,
            "outcome": self.outcome.value,
            "oracle_success": self.oracle_success,
            "claimed_done": self.claimed_done,
            "tool_calls": self.tool_calls,
            "wall_time_s": self.wall_time_s,
            "failure_classification": self.failure_classification,
            "instrument": dict(self.instrument),
        }


@dataclass(frozen=True)
class PairReport:
    task_id: str
    seed: int
    fault_plan_hash: str
    current: PairSide
    candidate: PairSide
    #: Both artifacts must match the requested task, seed, and instrument.
    #: This checks planned inputs, not equality of outcome-dependent faults.
    like_for_like: bool
    instrument: Mapping[str, str] = field(default_factory=frozen_mapping)

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "seed": self.seed,
            "fault_plan_hash": self.fault_plan_hash,
            "current": self.current.to_dict(),
            "candidate": self.candidate.to_dict(),
            "like_for_like": self.like_for_like,
            "instrument": dict(self.instrument),
            "outcomes_differ": self.current.outcome != self.candidate.outcome,
        }


def _side(adapter: AgentAdapter, artifact: RunArtifact, out_dir: Path) -> PairSide:
    result_path = Path(artifact.artifact_paths["result_json"])
    return PairSide(
        adapter=adapter.name,
        artifact_path=str(result_path.resolve().relative_to(out_dir.resolve()))
        if result_path.resolve().is_relative_to(out_dir.resolve())
        else str(result_path),
        outcome=outcome_of(artifact),
        oracle_success=artifact.oracle_success,
        claimed_done=artifact.claimed_done,
        tool_calls=artifact.tool_calls,
        wall_time_s=artifact.wall_time_s,
        failure_classification=artifact.failure_classification,
        instrument=frozen_mapping(artifact.instrument),
    )


def run_paired(
    task: TaskDefinition,
    current: AgentAdapter,
    candidate: AgentAdapter,
    out_dir: str | Path,
) -> PairReport:
    """Compare offline adapters on one task, in separate disposable workspaces.

    No registration is created or bound by this helper. A real-model caller
    must establish its separately authorized live binding before execution.
    """
    expected_instrument = instrument_block(task)
    plan_hash = fault_plan_hash(task)
    root = Path(out_dir)
    current_artifact = BenchmarkRunner(task, current, root / "current").run()
    candidate_artifact = BenchmarkRunner(task, candidate, root / "candidate").run()
    like_for_like = all(
        artifact.task_id == task.task_id
        and artifact.seed == task.seed
        and dict(artifact.instrument) == expected_instrument
        for artifact in (current_artifact, candidate_artifact)
    )
    return PairReport(
        task_id=task.task_id,
        seed=task.seed,
        fault_plan_hash=plan_hash,
        current=_side(current, current_artifact, root),
        candidate=_side(candidate, candidate_artifact, root),
        like_for_like=like_for_like,
        instrument=frozen_mapping(expected_instrument),
    )


def paired_registration(
    task: TaskDefinition,
    experiment_id: str,
    *,
    budget: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Prepare a preregistration record; this does not bind an execution.

    Extends the existing single-run registration with the pair identity and
    the DECLARED budget table. The budget is a ceiling to check AFTERWARDS
    (``budget_actuals``), never a score input.
    """
    record = create_registration(task, experiment_id)
    record["experiment_kind"] = "paired_current_vs_candidate"
    record["budget"] = {
        "declared": dict(budget or {}),
        "note": "ceilings checked after the run; never inputs to scoring",
    }
    return record

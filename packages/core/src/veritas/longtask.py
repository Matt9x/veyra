"""Long-Task Capability MVP.

The goal is NOT a planner. The goal is that the current single agent can carry a
genuinely long task across interruptions: pause at a safe boundary, die or be
stopped, and be resumed later in a **fresh process + fresh session** -- the
current product default -- continuing from persisted state instead of starting
over.

The closed loop this module implements:

    task -> subgoal progress -> tools/model turns -> checkpoint
         -> pause / interruption -> fresh process -> restore
         -> recall relevant context/memory -> continue unfinished work
         -> verifier -> DONE / BLOCKED

Design rules, each enforced somewhere machine-checkable:

- **TaskSpec stays the authority.** Subgoals are execution bookkeeping only: they
  cannot change allowed_paths, must_not_modify, success_conditions, or
  permissions. Steering (user intent mid-task) changes `current_goal` -- a string
  the model sees -- and nothing else. There is no API here that even *receives* a
  TaskSpec mutation: the controller never holds a mutable spec.
- **Reuse, do not rebuild.** Pause/resume rides on the Recovery MVP: journal +
  checkpoint + reconcile. Budget authority stays with spec.budget and the
  runner's existing hard checks; this module only *renders* usage.
- **Flat ordered subgoals.** No plan trees, no DAGs, no model-generated plan
  explosion: a list with four statuses (PENDING/IN_PROGRESS/DONE/BLOCKED) and
  evidence refs on DONE.
- **Memory triggers are registered, not continuous.** L1 is snapshotted ONCE at
  task start (stable Z1 bytes); L2 recall happens only at registered events
  (task_start / resume / subgoal_transition / failure_recovery), with an explicit
  scope allow-list (M1), and lands in Z3 only.

Deliberately NOT here: multi-agent planners, workflow DSLs, mid-tool suspension,
persistent hosts, budget self-extension, memory agents.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .lease import LeaseManager, StaleLease
from .memory import EpisodicMemory, HotProjectMemory

SUBGOAL_STATUSES = ("PENDING", "IN_PROGRESS", "DONE", "BLOCKED")
TASK_STATUSES = ("RUNNING", "PAUSED", "DONE", "BLOCKED")

# The only events allowed to trigger an L2 recall. Anything else (per-turn
# recall, time-based recall) is out of scope by mandate.
RECALL_TRIGGERS = ("task_start", "resume", "subgoal_transition", "failure_recovery")


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())


@dataclass
class Subgoal:
    id: str
    description: str
    status: str = "PENDING"  # PENDING | IN_PROGRESS | DONE | BLOCKED
    evidence_refs: list[str] = field(default_factory=list)

    def to_json(self) -> dict:
        return self.__dict__.copy()


@dataclass
class LongTaskState:
    """The persisted long-task record. Exactly the MVP field set.

    LT-1: ``l1_snapshot`` is the FROZEN L1 rendering for the whole task,
    persisted at task start. A fresh-process resume restores it and never
    re-queries current L1 -- L1 changes made after the task started only affect
    the NEXT task.

    LT-2: ``active_elapsed_s`` is the cumulative RUNNING time across all
    process segments. Paused/offline time does not count. It is the authority
    for the elapsed hard budget across resume, so repeated resume cannot
    enlarge TaskSpec.max_elapsed_s.
    """

    run_id: str
    task_id: str
    task_status: str = "RUNNING"  # RUNNING | PAUSED | DONE | BLOCKED | STOPPED
    current_goal: str = ""
    subgoals: list[Subgoal] = field(default_factory=list)
    completed_side_effects: list[str] = field(default_factory=list)
    tool_calls: int = 0
    model_requests: int = 0
    budget_remaining: dict = field(default_factory=dict)
    pause_reason: str | None = None
    resume_cursor: dict | None = None
    checkpoint_id: str | None = None
    updated_at: str = field(default_factory=_now)
    l1_snapshot: list[str] = field(default_factory=list)
    active_elapsed_s: float = 0.0
    # WP-03b: which segment of this task is running, and under whose lease. Empty for
    # a task that has never opened a segment, so an old state file reads as "no lease"
    # rather than as a fabricated owner.
    lease_owner: str | None = None
    lease_heartbeat_at: float | None = None
    resume_generation: int = 0

    def to_json(self) -> dict:
        payload = self.__dict__.copy()
        payload["subgoals"] = [subgoal.to_json() for subgoal in self.subgoals]
        return payload

    @classmethod
    def from_json(cls, payload: dict) -> "LongTaskState":
        known = {name for name in cls.__dataclass_fields__}  # noqa: C416 -- clarity over cleverness
        filtered = {key: value for key, value in payload.items() if key in known}
        subgoals = [Subgoal(**item) for item in filtered.pop("subgoals", [])]
        state = cls(**filtered)
        state.subgoals = subgoals
        return state


def _write_atomic(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temp_name = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            out.write(json.dumps(payload, ensure_ascii=False, indent=1))
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp_name, path)
    except BaseException:
        if os.path.exists(temp_name):
            os.unlink(temp_name)
        raise


class LongTaskError(RuntimeError):
    pass


class LongTaskController:
    """Owns the long-task state file and the pause/resume/steer/recall rules.

    One controller per task, across processes: run 1 creates it, the resumed
    process re-creates it with :meth:`restore` pointed at the same meta dir.
    """

    def __init__(
        self,
        meta_dir: Path,
        *,
        task_id: str,
        project_scope: str,
        hot_memory: HotProjectMemory | None = None,
        episodic_memory: EpisodicMemory | None = None,
        memory_graph_backend: object | None = None,
        soft_warning_fraction: float = 0.2,
        clock: Callable[[], float] | None = None,
        leases: "LeaseManager | None" = None,
        owner: str | None = None,
    ):
        self.meta_dir = Path(meta_dir)
        self.state_path = self.meta_dir / "longtask.json"
        self.task_id = task_id
        self.project_scope = project_scope
        self.task_scope = f"task:{task_id}"
        self.hot_memory = hot_memory
        self.episodic_memory = episodic_memory
        # M6A: OPTIONAL MemoryGraph backend seam. ``None`` is the default and the
        # ONLY value in normal operation -- the feature flag lives in the caller
        # (dailydriver), so this module never reads the flag and never imports the
        # external package. Its contribution is APPENDED after the legacy lines
        # and it can never replace, reorder or suppress them.
        self.memory_graph_backend = memory_graph_backend
        # M6A telemetry: diagnostics are recorded here and NEVER rendered into the
        # model-visible context (only ``take_recalls()`` output reaches Z3).
        self._mg_diagnostics: list[dict] = []
        self.soft_warning_fraction = soft_warning_fraction
        # deterministic-clock injection for tests; real processes use monotonic
        self._clock = clock or time.monotonic
        # LT-1: the L1 snapshot frozen at task start lives in the persisted
        # state; this in-process field is just the working copy
        self.l1_lines: list[str] = []
        # LT-2: the current process segment's clock origin (None = not running)
        self._segment_started: float | None = None
        # WP-03b: OPTIONAL lease seam. ``None`` (the default, and what every existing
        # caller gets) leaves segment bookkeeping byte-identical to before. With a
        # manager supplied, opening a segment takes the lease and closing it releases
        # it, so a second process cannot start a segment on a run someone else holds.
        self._leases = leases
        self._owner = owner or f"pid-{os.getpid()}"
        # recall lines produced by the last registered trigger; consumed into Z3
        # by the next context build and then cleared
        self._pending_recalls: list[str] = []
        self._recall_log: list[dict] = []
        self.state: LongTaskState | None = None

    def _lease_run_id(self) -> str:
        return self.state.run_id if self.state is not None else ""
        # recall lines produced by the last registered trigger; consumed into Z3
        # by the next context build and then cleared
        self._pending_recalls: list[str] = []
        self._recall_log: list[dict] = []
        self.state: LongTaskState | None = None

    # -- active-elapsed accounting (LT-2) ----------------------------------------

    def _open_segment(self) -> None:
        self._segment_started = self._clock()
        if self._leases is None or self.state is None:
            return
        # A segment performs effects, so it must hold the lease. Acquire raises
        # StaleLease when another writer holds a live reservation: the second segment
        # never starts, instead of starting and racing.
        decision = self._leases.acquire(self._lease_run_id(), self._owner)
        if decision.lease is not None:
            self.state.lease_owner = decision.lease.owner
            self.state.lease_heartbeat_at = decision.lease.heartbeat_at
            self.state.resume_generation = decision.lease.generation

    def _close_segment(self) -> None:
        """Fold the current segment into the cumulative active elapsed."""
        if self.state is None or self._segment_started is None:
            self._segment_started = None
            return
        self.state.active_elapsed_s += max(0.0, self._clock() - self._segment_started)
        self._segment_started = None
        if self._leases is not None and self.state.lease_owner == self._owner:
            try:
                self._leases.release(self._lease_run_id(), self._owner)
            except StaleLease:
                # Someone else owns the lease now: releasing it would be taking an
                # action on a reservation we no longer hold.
                pass
            self.state.lease_owner = None
            self.state.lease_heartbeat_at = None

    def active_elapsed(self) -> float:
        """Cumulative RUNNING seconds across every process segment.

        Read-only observation. Nothing here can enlarge max_elapsed_s: the
        authority for that stays in TaskSpec, and this value only ever grows
        while the task actually runs.
        """
        if self.state is None:
            return 0.0
        running = 0.0 if self._segment_started is None else max(0.0, self._clock() - self._segment_started)
        return self.state.active_elapsed_s + running

    # -- task lifecycle ---------------------------------------------------------

    def start(self, *, run_id: str, task_request: str) -> LongTaskState:
        """Begin (or re-begin after restore) the long task in this process."""
        if self.state is None:
            self.state = LongTaskState(run_id=run_id, task_id=self.task_id, current_goal=task_request)
        else:
            self.state.run_id = run_id
            self.state.task_status = "RUNNING"
            self.state.pause_reason = None
            self.state.resume_cursor = None
        if self.state.subgoals:
            self._activate_first_pending()
        self.state.updated_at = _now()
        self._open_segment()
        self.save()
        self.trigger_recall("task_start")
        return self.state

    def declare_subgoals(self, descriptions: list[str]) -> list[Subgoal]:
        """Declare the flat ordered plan. Callable once, before start completes.

        Subgoals are an execution aid declared by the orchestrator (or a one-time
        decomposition). The model cannot grow this list at runtime.
        """
        if self.state is None:
            raise LongTaskError("start() must run before subgoals are declared")
        if self.state.subgoals:
            raise LongTaskError("subgoals are already declared; this plan is not editable mid-task")
        if not descriptions:
            raise LongTaskError("a long task needs at least one subgoal")
        self.state.subgoals = [
            Subgoal(id=f"sg-{index + 1}", description=description) for index, description in enumerate(descriptions)
        ]
        self._activate_first_pending()
        self.state.updated_at = _now()
        self.save()
        return self.state.subgoals

    def current_subgoal(self) -> Subgoal | None:
        if self.state is None:
            return None
        for subgoal in self.state.subgoals:
            if subgoal.status == "IN_PROGRESS":
                return subgoal
        return None

    def complete_current(self, evidence_refs: list[str]) -> Subgoal | None:
        """Mark the active subgoal DONE with evidence and advance.

        DONE without evidence is rejected: an unevidenced subgoal completion is
        exactly the "self-declared completion" pattern Veritas exists to prevent.
        """
        if self.state is None:
            raise LongTaskError("no long task state")
        subgoal = self.current_subgoal()
        if subgoal is None:
            return None
        if not evidence_refs:
            raise LongTaskError(f"subgoal {subgoal.id} cannot complete without evidence_refs")
        subgoal.status = "DONE"
        subgoal.evidence_refs = list(evidence_refs)
        nxt = self._activate_first_pending()
        if nxt is None:
            # every subgoal is terminal; the TASK is still only DONE by the
            # verifier -- this just means the plan is exhausted
            self.state.current_goal = self.state.current_goal or "all subgoals terminal"
        else:
            self.trigger_recall("subgoal_transition")
        self.state.updated_at = _now()
        self.save()
        return subgoal

    def block_current(self, reason: str) -> Subgoal | None:
        if self.state is None:
            raise LongTaskError("no long task state")
        subgoal = self.current_subgoal()
        if subgoal is None:
            return None
        subgoal.status = "BLOCKED"
        subgoal.evidence_refs = [f"blocked:{reason}"]
        self._activate_first_pending()
        self.state.updated_at = _now()
        self.save()
        return subgoal

    def _activate_first_pending(self) -> Subgoal | None:
        assert self.state is not None
        for subgoal in self.state.subgoals:
            if subgoal.status == "IN_PROGRESS":
                return subgoal
        for subgoal in self.state.subgoals:
            if subgoal.status == "PENDING":
                subgoal.status = "IN_PROGRESS"
                self.state.current_goal = subgoal.description
                return subgoal
        return None

    # -- steering ---------------------------------------------------------------

    def steer(self, new_goal: str, *, source: str = "user") -> str:
        """User steering: change the current goal, change NOTHING else.

        This is deliberately narrow. Authority lives in the TaskSpec, which the
        controller never touches; steering can reprioritize what the agent works
        toward but cannot smuggle new permissions or scope into the run.
        """
        if self.state is None:
            raise LongTaskError("no long task state")
        if not new_goal.strip():
            raise LongTaskError("steered goal cannot be empty")
        self.state.current_goal = new_goal.strip()
        self.state.updated_at = _now()
        self.save()
        return self.state.current_goal

    # -- pause / resume -----------------------------------------------------------

    def pause(self, reason: str, *, cursor: dict | None = None, checkpoint_id: str | None = None) -> LongTaskState:
        """Pause at a safe boundary. Persisted immediately; the process may die."""
        if self.state is None:
            raise LongTaskError("no long task state")
        if self.state.task_status == "PAUSED":
            return self.state
        # paused/offline time does not count toward the active elapsed budget
        self._close_segment()
        self.state.task_status = "PAUSED"
        self.state.pause_reason = reason
        self.state.resume_cursor = cursor or {}
        if checkpoint_id:
            self.state.checkpoint_id = checkpoint_id
        self.state.updated_at = _now()
        self.save()
        return self.state

    def restore(self, *, workspace: Path, journal, checkpoint_path: Path) -> LongTaskState:
        """Rebuild in a FRESH process. Reuses Recovery end to end:

        load long-task state -> load journal -> reconcile disk -> seed counters
        from the checkpoint -> mark task RUNNING again.
        """
        if not self.state_path.exists():
            raise LongTaskError(f"no long-task state at {self.state_path}")
        payload = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.state = LongTaskState.from_json(payload)
        if self.state.task_status not in ("PAUSED", "RUNNING"):
            raise LongTaskError(f"task is terminal ({self.state.task_status}); nothing to resume")
        # Recovery: the journal is the write-ahead record of Veritas edits.
        journal.load()
        reconciled = journal.reconcile(workspace)
        # anything reconciled as applied is a completed side effect: resume must
        # not re-execute it
        for path in reconciled["applied"]:
            if path not in self.state.completed_side_effects:
                self.state.completed_side_effects.append(path)
        for path in journal.applied_paths():
            if path not in self.state.completed_side_effects:
                self.state.completed_side_effects.append(path)
        # budget counters survive the process boundary via the checkpoint
        from .recovery import read_checkpoint

        if Path(checkpoint_path).exists():
            checkpoint = read_checkpoint(Path(checkpoint_path))
            self.state.checkpoint_id = f"checkpoint:{checkpoint.saved_at}"
            self.state.tool_calls = max(self.state.tool_calls, checkpoint.tool_calls)
            self.state.model_requests = max(self.state.model_requests, checkpoint.model_requests)
        self.state.task_status = "RUNNING"
        self.state.pause_reason = None
        self.state.updated_at = _now()
        self._open_segment()
        self.save()
        self.trigger_recall("resume")
        return self.state

    # -- memory triggers ----------------------------------------------------------

    def take_l1_snapshot(self) -> list[str]:
        """The frozen L1 rendering for the whole task (LT-1).

        First call in the FIRST process reads current project L1 once and
        PERSISTS it into the long-task state. Every later call -- including a
        fresh-process resume -- returns the persisted snapshot and never
        re-queries current L1: records added/corrected/superseded after the
        task started only affect the NEXT task.
        """
        if self.state is not None and self.state.l1_snapshot:
            self.l1_lines = list(self.state.l1_snapshot)
            return self.l1_lines
        if self.hot_memory is not None:
            records = self.hot_memory.active(scope=self.project_scope)
            self.l1_lines = [f"[{r.source} conf={r.confidence:.2f}] {r.content}" for r in records]
        else:
            self.l1_lines = []
        if self.state is not None:
            self.state.l1_snapshot = list(self.l1_lines)
            self.save()
        return self.l1_lines

    def trigger_recall(self, event: str) -> list[str]:
        """L2 recall at a REGISTERED trigger only.

        The query is generated mechanically from the current goal; the scope
        allow-list is explicit (task / project / global) and enforced by the
        EpisodicMemory SQL (M1). Results wait in _pending_recalls until the next
        context build renders them into Z3.

        M6A: when an optional MemoryGraph backend is attached, its lines are
        APPENDED after the legacy lines. Legacy ordering, scope allow-list, query
        derivation and the recall limit are untouched; with no backend the
        behaviour is byte-identical to the pre-M6A product.
        """
        if event not in RECALL_TRIGGERS:
            raise LongTaskError(f"{event!r} is not a registered recall trigger")
        if self.state is None or self.episodic_memory is None:
            return []
        query = self.state.current_goal or self.task_id
        scopes = [self.task_scope, self.project_scope, "global"]
        records = self.episodic_memory.recall(query, scopes=scopes, limit=3)
        lines = [f"[{r.source} conf={r.confidence:.2f} scope={r.scope}] {r.content}" for r in records]

        mg_lines: list[str] = []
        mg_diagnostic: str | None = None
        if self.memory_graph_backend is not None:
            outcome = self.memory_graph_backend.recall(query)
            mg_lines = list(outcome.lines)
            mg_diagnostic = outcome.diagnostic
            self._mg_diagnostics.append(
                {"event": event, "diagnostic": outcome.diagnostic, "lines": len(mg_lines), "at": _now()}
            )

        self._pending_recalls = lines + mg_lines
        self._recall_log.append(
            {
                "event": event,
                "query": query,
                "hits": len(lines),
                "mg_hits": len(mg_lines),
                "mg_diagnostic": mg_diagnostic,
                "at": _now(),
            }
        )
        self.state.updated_at = _now()
        return self._pending_recalls

    @property
    def memory_graph_diagnostics(self) -> list[dict]:
        """M6A telemetry only -- never rendered into any context zone."""
        return list(self._mg_diagnostics)

    def take_recalls(self) -> list[str]:
        """Consume pending recall lines into the next Z3 build (then clear)."""
        lines, self._pending_recalls = self._pending_recalls, []
        return lines

    @property
    def recall_log(self) -> list[dict]:
        return list(self._recall_log)

    # -- budget awareness -----------------------------------------------------------

    def budget_snapshot(self, spec_budget, *, tool_calls: int, model_requests: int, elapsed_s: float) -> dict:
        """Observable budget state for the model. The model can SEE this; it
        cannot extend any of it -- the hard checks stay in the runner on spec.budget."""
        tool_remaining = max(0, spec_budget.max_tool_calls - tool_calls)
        model_remaining = max(0, spec_budget.max_model_requests - model_requests)
        elapsed_remaining = max(0, int(spec_budget.max_elapsed_s - elapsed_s))
        threshold = self.soft_warning_fraction

        def _soft(remaining: int, total: int) -> bool:
            return total > 0 and (remaining / total) <= threshold

        warning = (
            _soft(tool_remaining, spec_budget.max_tool_calls)
            or _soft(model_remaining, spec_budget.max_model_requests)
            or _soft(elapsed_remaining, spec_budget.max_elapsed_s)
        )
        return {
            "tool_calls_used": tool_calls,
            "tool_calls_remaining": tool_remaining,
            "model_requests_used": model_requests,
            "model_requests_remaining": model_remaining,
            "elapsed_remaining_s": elapsed_remaining,
            "soft_warning": warning,
        }

    # -- bookkeeping ----------------------------------------------------------------

    def record_side_effect(self, path: str) -> None:
        if self.state is None:
            return
        if path not in self.state.completed_side_effects:
            self.state.completed_side_effects.append(path)

    def sync_counters(self, *, tool_calls: int, model_requests: int, budget: dict | None = None) -> None:
        if self.state is None:
            return
        self.state.tool_calls = tool_calls
        self.state.model_requests = model_requests
        if budget is not None:
            self.state.budget_remaining = budget
        self.state.updated_at = _now()

    def finish(self, status: str) -> None:
        if self.state is None:
            return
        if status not in ("DONE", "BLOCKED", "STOPPED"):
            raise LongTaskError(f"invalid terminal status {status}")
        self._close_segment()
        self.state.task_status = status
        self.state.updated_at = _now()
        self.save()

    def stop(self, reason: str) -> LongTaskState:
        """G3 (ADR-0055): cooperative cancellation at a safe boundary.

        Distinct from :meth:`pause`: PAUSED promises a later segment, STOPPED
        is the operator ending the task. Restore refuses a STOPPED task for
        the same reason it refuses a DONE one -- the terminal status is the
        contract, not an implementation detail.
        """
        if self.state is None:
            raise LongTaskError("no long task state")
        if self.state.task_status in ("DONE", "BLOCKED", "STOPPED"):
            return self.state
        self._close_segment()
        self.state.task_status = "STOPPED"
        self.state.pause_reason = reason
        self.state.updated_at = _now()
        self.save()
        return self.state

    # -- persistence ------------------------------------------------------------------

    def save(self) -> None:
        if self.state is None:
            return
        _write_atomic(self.state_path, self.state.to_json())

    def load_state_for_status(self) -> LongTaskState | None:
        """Read-only view of the persisted state (status/history surfaces).

        Never opens a running segment, never mutates anything: safe to call
        while another process owns the task.
        """
        if self.state is not None:
            return self.state
        if not self.state_path.exists():
            return None
        payload = json.loads(self.state_path.read_text(encoding="utf-8"))
        return LongTaskState.from_json(payload)

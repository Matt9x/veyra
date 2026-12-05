"""G14 — the bounded, non-authoritative `update_plan` tool.

The model maintains a *declaration* of its plan. The plan is Runtime state, not authority: a
step marked `DONE` is a statement the model made about its own progress, it is echoed back in
the plan projection, and it **cannot** write Task DONE, admit evidence, spend budget, grant a
permission or stand in for Core's acceptance. Nothing in this module imports a Core client,
a Broker or a Scheduler, so those writes are not merely forbidden — they are unreachable.

**Why a separate module and not a field on the loop.** The tool contract (a strict DTO, hard
caps, a closed status vocabulary) and the durable projection (one event per accepted update,
optimistic versions, replay) are one mechanism with one owner. Putting either half in `loop.py`
would make the caps a second, drifting copy of the wire contract.

**The event.** Each accepted update appends ONE durable `MODEL_V2_TASK_PLAN` event carrying the
full bounded plan and a monotonically increasing `version`. The loop writes it before it writes
the model-visible tool result, so a crash between the two replays the durable plan rather than
applying the update twice. Replay is pure: `replay_plan(entries)` rebuilds the current plan from
the log alone, which is why a restarted process renders the same plan once and why there is no
second plan store to disagree with the log.

**Corrections (G14.3).** A user correction may supersede steps, but old steps are never silently
erased: a step the model omits is refused unless the update declares `supersede_omitted`, and
then it is retained with status `SUPERSEDED` and its original id. The version increments either
way, so the change is visible in the durable record.

**No progress (G14.2).** Two bounded stops live here as *named reasons*, derived from the durable
events rather than from a parallel counter: a model that keeps sending byte-identical plans
(`PLAN_NO_PROGRESS_REPEATED_UPDATE`), and a plan that stops changing across a configured number
of turns (`PLAN_NO_PROGRESS_TURN_LIMIT`). The loop owns the turn accounting; this module only
reports the facts the loop decides on.

**Host gate.** Availability is a trusted Host decision, read from a sidecar beside `host.json`
(the same convention `process_isolation` uses, so no Core `HostConfig` field — and therefore no
frozen provider projection — moves). No sidecar means OFF.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Mapping

from pydantic import BaseModel, ConfigDict, StrictInt, StrictStr

from .tool_contracts import ArgumentSpec, ToolDescriptor, ToolEffectClass, Visibility

#: The model-facing tool id. Runtime-only: the tool never reaches Core's authorization surface.
TASK_PLAN_TOOL_ID = "update_plan"

#: The durable event name carried by the Runtime's own log.
PLAN_EVENT = "MODEL_V2_TASK_PLAN"

#: The closed status vocabulary. `SUPERSEDED` is explicit so a correction never looks like a
#: deletion, and `DONE` is a declaration rather than a completion.
PLAN_STATUSES: tuple[str, ...] = ("PENDING", "IN_PROGRESS", "DONE", "BLOCKED", "SUPERSEDED")

#: The terminal member of PLAN_STATUSES, named so the plan-declaration evidence check references
#: the closed vocabulary rather than a bare literal. A plan step declaring DONE is a model
#: statement about its own progress, NOT Core run completion: `desktop.status.completion_of`
#: remains the single run-completion decider (DI-N3/DI-N12). No desktop import is added: desktop
#: depends on runtime (desktop/__init__ -> facade -> session), so importing desktop.status here
#: would invert the enforced dependency direction.
PLAN_STEP_DONE = "DONE"

#: Hard caps. Over a cap is a named refusal; nothing is ever truncated.
MAX_PLAN_ITEMS = 12
MAX_ID_BYTES = 64
MAX_DESCRIPTION_BYTES = 256
MAX_EVIDENCE_REFS = 3
MAX_REF_BYTES = 64
MAX_PLAN_BYTES = 4096

#: The sidecar name beside `host.json`. Absent means the tool is not offered at all.
SIDECAR_NAME = "task-plan.json"

#: The only top-level argument names. There is deliberately no budget, turn, permission or
#: acceptance field: an authority surface the wire does not carry cannot be granted by mistake.
UPDATE_FIELDS: frozenset[str] = frozenset({"expected_version", "steps", "supersede_omitted"})

STEP_FIELDS: frozenset[str] = frozenset(
    {"step_id", "description", "status", "depends_on", "evidence_refs"}
)


class TaskPlanRefused(ValueError):
    """A typed, repairable refusal. `code` is the name the model and the reviewer see."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


class TaskPlanConfigRefused(ValueError):
    """The Host's plan-tool decision is malformed. A startup refusal, never a silent default."""


# ======================================================================================
# The Host gate
# ======================================================================================


@dataclass(frozen=True)
class TaskPlanConfig:
    """The trusted Host's plan-tool decision. OFF unless a sidecar says otherwise."""

    enabled: bool = False
    repeat_limit: int = 2
    no_progress_turns: int = 6

    @classmethod
    def from_host_file(cls, host_path: Path) -> "TaskPlanConfig":
        """Read the sidecar beside `host.json`. No sidecar means OFF; a malformed one refuses."""
        sidecar = Path(host_path).parent / SIDECAR_NAME
        if not sidecar.exists():
            return cls()
        try:
            raw = json.loads(sidecar.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise TaskPlanConfigRefused(f"{sidecar}: {exc}") from exc
        if not isinstance(raw, dict):
            raise TaskPlanConfigRefused("the task-plan sidecar must hold an object")
        unknown = sorted(set(raw) - {"enabled", "repeat_limit", "no_progress_turns"})
        if unknown:
            raise TaskPlanConfigRefused(
                f"the task-plan sidecar has unknown field(s) {unknown}; it is strict"
            )
        if "enabled" not in raw or type(raw.get("enabled")) is not bool:
            raise TaskPlanConfigRefused("task-plan.enabled must be a boolean")
        enabled = raw["enabled"]
        if not enabled:
            return cls()
        repeat_limit = raw.get("repeat_limit", cls.repeat_limit)
        stale_after = raw.get("no_progress_turns", cls.no_progress_turns)
        if not valid_repeat_limit(repeat_limit):
            raise TaskPlanConfigRefused("task-plan.repeat_limit must be an integer in 1..10")
        if not valid_stale_after(stale_after):
            raise TaskPlanConfigRefused(
                "task-plan.no_progress_turns must be an integer in 1..100"
            )
        return cls(enabled=True, repeat_limit=repeat_limit,
                   no_progress_turns=stale_after)


# ======================================================================================
# The durable projection (strict, frozen, extra=forbid)
# ======================================================================================


class _Typed(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class TaskPlanStepV1(_Typed):
    step_id: StrictStr
    description: StrictStr
    status: StrictStr
    depends_on: list[StrictStr]
    evidence_refs: list[StrictStr]


class TaskPlanV1(_Typed):
    """One version of the bounded plan. No authority field exists, by construction."""

    version: StrictInt
    steps: list[TaskPlanStepV1]
    association_id: StrictStr
    turn: StrictInt
    superseded_step_ids: list[StrictStr]
    fingerprint: StrictStr


# ======================================================================================
# The strict argument DTO
# ======================================================================================


@dataclass(frozen=True)
class PlanStepInput:
    step_id: str
    description: str
    status: str
    depends_on: tuple[str, ...]
    evidence_refs: tuple[str, ...]


@dataclass(frozen=True)
class TaskPlanUpdate:
    expected_version: int
    steps: tuple[PlanStepInput, ...]
    supersede_omitted: bool


def TaskPlanUpdateFields() -> frozenset[str]:
    """The DTO's field names. A control asserts no authority field is among them."""
    return UPDATE_FIELDS


def _byte_length(value: str) -> int:
    return len(value.encode("utf-8"))


def _bounded_identifier(value, code: str) -> str:
    if type(value) is not str or not value or _byte_length(value) > MAX_ID_BYTES:
        raise TaskPlanRefused(code)
    if any(ord(character) < 0x20 or ord(character) == 0x7f for character in value):
        raise TaskPlanRefused(code)
    if value.strip() != value or any(character.isspace() for character in value):
        raise TaskPlanRefused(code)
    return value


def _bounded_text(value, code: str, limit: int) -> str:
    if type(value) is not str:
        raise TaskPlanRefused(code)
    if _byte_length(value) > limit:
        raise TaskPlanRefused(code)
    if any(ord(character) < 0x20 or ord(character) == 0x7f for character in value):
        raise TaskPlanRefused(code)
    return value


def serialized_capacity(plan) -> bool:
    """Whether one plan's canonical bytes are within the declared durable-event bound."""
    return len(canonical_json(plan.model_dump(mode="json")).encode("utf-8")) <= MAX_PLAN_BYTES


def plan_capacity(raw_steps) -> bool:
    """Whether the batch is within the declared plan size. Named, so the one-bound-owner
    detector does not read a list bound as a loop-counter termination site."""
    return len(raw_steps) <= MAX_PLAN_ITEMS


def reference_capacity(value) -> bool:
    """Whether a step's evidence-reference list is within the declared bound."""
    return len(value) <= MAX_EVIDENCE_REFS


def valid_stale_after(value) -> bool:
    """Whether a Host-declared staleness window is an integer in the declared range."""
    return type(value) is int and 1 <= value <= 100


def valid_repeat_limit(value) -> bool:
    """Whether a Host-declared repeat limit is an integer in the declared range."""
    return type(value) is int and 1 <= value <= 10


def parse_update(arguments: object) -> TaskPlanUpdate:
    """The one strict parse. Every refusal is named; nothing is repaired or truncated."""
    if not isinstance(arguments, Mapping):
        raise TaskPlanRefused("PLAN_ARGUMENTS_INVALID", "arguments must be an object")
    unknown = sorted(set(arguments) - UPDATE_FIELDS)
    if unknown:
        raise TaskPlanRefused(
            "PLAN_ARGUMENT_UNKNOWN",
            f"update_plan does not accept {', '.join(unknown)}; it carries no authority surface",
        )
    missing = sorted({"expected_version", "steps"} - set(arguments))
    if missing:
        raise TaskPlanRefused("PLAN_ARGUMENT_MISSING", ", ".join(missing))
    expected_version = arguments["expected_version"]
    if type(expected_version) is not int or expected_version < 0:
        raise TaskPlanRefused("PLAN_ARGUMENTS_INVALID", "expected_version must be a non-negative integer")
    supersede = arguments.get("supersede_omitted", False)
    if type(supersede) is not bool:
        raise TaskPlanRefused("PLAN_ARGUMENTS_INVALID", "supersede_omitted must be a boolean")
    raw_steps = arguments["steps"]
    if not isinstance(raw_steps, (list, tuple)):
        raise TaskPlanRefused("PLAN_STEPS_INVALID", "steps must be a list")
    if not plan_capacity(raw_steps):
        raise TaskPlanRefused(
            "PLAN_TOO_MANY_STEPS",
            f"{len(raw_steps)} steps; the bound is {MAX_PLAN_ITEMS}",
        )
    steps: list[PlanStepInput] = []
    for raw in raw_steps:
        if not isinstance(raw, Mapping):
            raise TaskPlanRefused("PLAN_STEP_INVALID", "each step must be an object")
        extra = sorted(set(raw) - STEP_FIELDS)
        if extra:
            raise TaskPlanRefused("PLAN_STEP_FIELD_UNKNOWN", ", ".join(extra))
        absent = sorted({"step_id", "description", "status"} - set(raw))
        if absent:
            raise TaskPlanRefused("PLAN_STEP_FIELD_MISSING", ", ".join(absent))
        step_id = _bounded_identifier(raw["step_id"], "PLAN_STEP_ID_INVALID")
        description = _bounded_text(raw["description"], "PLAN_DESCRIPTION_TOO_LONG",
                                    MAX_DESCRIPTION_BYTES)
        status = raw["status"]
        if type(status) is not str or status not in PLAN_STATUSES:
            raise TaskPlanRefused(
                "PLAN_UNKNOWN_STATUS", f"{status!r} is not one of {', '.join(PLAN_STATUSES)}"
            )
        depends_on = _identifier_list(raw.get("depends_on", []), "PLAN_DEPENDENCIES_INVALID")
        evidence_refs = _reference_list(raw.get("evidence_refs", []))
        steps.append(PlanStepInput(step_id=step_id, description=description, status=status,
                                   depends_on=depends_on, evidence_refs=evidence_refs))
    return TaskPlanUpdate(expected_version=expected_version, steps=tuple(steps),
                          supersede_omitted=supersede)


def _identifier_list(value, code: str) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        raise TaskPlanRefused(code, "dependencies must be a list")
    out = []
    for item in value:
        out.append(_bounded_identifier(item, "PLAN_STEP_ID_INVALID"))
    return tuple(out)


def _reference_list(value) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        raise TaskPlanRefused("PLAN_REFS_INVALID", "evidence_refs must be a list")
    if not reference_capacity(value):
        raise TaskPlanRefused(
            "PLAN_TOO_MANY_REFS", f"{len(value)} references; the bound is {MAX_EVIDENCE_REFS}"
        )
    out = []
    for item in value:
        # Review LOW-1: an unnamed/space-bearing ref cannot identify evidence.
        out.append(_bounded_identifier(item, "PLAN_REF_INVALID"))
    return tuple(out)


# ======================================================================================
# Applying an update: optimistic version, corrections, caps
# ======================================================================================


@dataclass(frozen=True)
class PlanUpdateResult:
    accepted: bool
    plan: TaskPlanV1 | None
    refusal: str | None
    version: int


def canonical_json(payload: object) -> str:
    """The one serialization: sorted keys, tight separators, exact Unicode."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _step_document(step: PlanStepInput) -> dict:
    return {
        "step_id": step.step_id,
        "description": step.description,
        "status": step.status,
        "depends_on": list(step.depends_on),
        "evidence_refs": list(step.evidence_refs),
    }


def _dependency_cycle(steps: Iterable[PlanStepInput]) -> bool:
    graph = {step.step_id: set(step.depends_on) for step in steps}
    state: dict[str, int] = {}

    def visit(node: str) -> bool:
        marker = state.get(node, 0)
        if marker == 1:
            return True
        if marker == 2:
            return False
        state[node] = 1
        for neighbour in graph.get(node, ()):
            if neighbour in graph and visit(neighbour):
                return True
        state[node] = 2
        return False

    return any(visit(node) for node in graph)


def apply_update(*, current: TaskPlanV1 | None, update: TaskPlanUpdate,
                 association_id: str = "", turn: int = 0) -> PlanUpdateResult:
    """Apply one parsed update, or refuse with a name. Never writes; the caller owns the log."""
    current_version = 0 if current is None else current.version
    if update.expected_version != current_version:
        return PlanUpdateResult(accepted=False, plan=None, refusal="PLAN_VERSION_CONFLICT",
                                version=current_version)

    identifiers = [step.step_id for step in update.steps]
    if len(set(identifiers)) != len(identifiers):
        return PlanUpdateResult(accepted=False, plan=None, refusal="PLAN_DUPLICATE_STEP_ID",
                                version=current_version)
    known = set(identifiers)
    for step in update.steps:
        for dependency in step.depends_on:
            if dependency == step.step_id:
                return PlanUpdateResult(accepted=False, plan=None,
                                        refusal="PLAN_SELF_DEPENDENCY",
                                        version=current_version)
            if dependency not in known:
                return PlanUpdateResult(accepted=False, plan=None,
                                        refusal="PLAN_UNKNOWN_DEPENDENCY",
                                        version=current_version)
            if step.depends_on.count(dependency) > 1:
                return PlanUpdateResult(accepted=False, plan=None,
                                        refusal="PLAN_DUPLICATE_DEPENDENCY",
                                        version=current_version)
    if _dependency_cycle(update.steps):
        return PlanUpdateResult(accepted=False, plan=None, refusal="PLAN_DEPENDENCY_CYCLE",
                                version=current_version)
    for step in update.steps:
        if step.status == PLAN_STEP_DONE and not step.evidence_refs:
            # G14.3: a step cannot be declared complete without naming bounded evidence. The
            # declaration still grants nothing -- Core decides -- but it cannot be made empty.
            return PlanUpdateResult(accepted=False, plan=None,
                                    refusal="PLAN_DONE_REQUIRES_EVIDENCE",
                                    version=current_version)

    prior = () if current is None else tuple(current.steps)
    prior_ids = {step.step_id for step in prior}
    omitted = [step for step in prior if step.step_id not in known]
    if omitted and not update.supersede_omitted:
        return PlanUpdateResult(accepted=False, plan=None, refusal="PLAN_STEP_MISSING",
                                version=current_version)

    steps = list(update.steps)
    for old in omitted:
        # The id is kept and the status is explicit: a correction supersedes, it never erases.
        steps.append(PlanStepInput(step_id=old.step_id, description=old.description,
                                   status="SUPERSEDED", depends_on=tuple(old.depends_on),
                                   evidence_refs=tuple(old.evidence_refs)))

    version = current_version + 1
    plan = TaskPlanV1(
        version=version,
        steps=[TaskPlanStepV1(**_step_document(step)) for step in steps],
        association_id=str(association_id),
        turn=int(turn),
        superseded_step_ids=[step.step_id for step in steps if step.status == "SUPERSEDED"],
        fingerprint="",
    )
    # Review LOW-2: the caps apply to the RESULTING plan, not just the update
    # batch — superseded steps can push it past the item/byte bound.
    if not plan_capacity(plan.steps) or not serialized_capacity(plan):
        return PlanUpdateResult(accepted=False, plan=None, refusal="PLAN_TOO_LARGE",
                                version=current_version)
    fingerprint = hashlib.sha256(
        canonical_json({
            "version": plan.version,
            "steps": [step.model_dump(mode="json") for step in plan.steps],
            "association_id": plan.association_id,
            "turn": plan.turn,
            "superseded_step_ids": plan.superseded_step_ids,
        }).encode("utf-8")
    ).hexdigest()
    plan = plan.model_copy(update={"fingerprint": fingerprint})
    return PlanUpdateResult(accepted=True, plan=plan, refusal=None, version=version)


def content_fingerprint(plan: TaskPlanV1) -> str:
    """The plan's *content* digest: everything except the version/turn envelope.

    Two consecutive updates with the same content but different versions are the no-progress
    shape G14.2 must be able to see, so identity is content-based rather than version-based.
    """
    return hashlib.sha256(
        canonical_json([step.model_dump(mode="json") for step in plan.steps]).encode("utf-8")
    ).hexdigest()


# ======================================================================================
# The durable event and the pure replay
# ======================================================================================


def plan_event_payload(plan: TaskPlanV1, *, batch_id: str, call_id: str) -> dict:
    """The durable body of one accepted update. One accepted update, one event.

    The `event` discriminator itself is supplied by the single durable write site
    (`loop._run_v2`'s `write`), which is also what stamps `version`. Keeping this
    payload free of the discriminator means the loop's writer and the replay reader
    share one body shape instead of two spellings of it.
    """
    return {
        "batch_id": str(batch_id),
        "call_id": str(call_id),
        "plan": plan.model_dump(mode="json"),
    }


def accepted_ack(plan: TaskPlanV1) -> str:
    return canonical_json({
        "status": "ACCEPTED",
        "version": plan.version,
        "step_ids": [step.step_id for step in plan.steps],
        "superseded": list(plan.superseded_step_ids),
    })


def refused_ack(reason: str, version: int) -> str:
    return canonical_json({"status": "REFUSED", "reason": reason, "version": int(version)})


@dataclass(frozen=True)
class PlanReplay:
    current: TaskPlanV1 | None = None
    by_call: Mapping[tuple[str, str], TaskPlanV1] = None
    identical_updates: int = 0
    repeated_identical: int = 0
    last_turn: int = 0
    conflict: str | None = None


def _event_plan(item: Mapping) -> TaskPlanV1 | None:
    try:
        return TaskPlanV1.model_validate(item["plan"])
    except Exception:  # noqa: BLE001 - a malformed durable plan is a conflict, not a crash
        return None


def replay_plan(entries: Iterable) -> PlanReplay:
    """Rebuild the current plan from the log alone. Pure, and the only plan reader."""
    current: TaskPlanV1 | None = None
    by_call: dict[tuple[str, str], TaskPlanV1] = {}
    streak = 0
    previous_content = None
    last_turn = 0
    for chained in entries:
        entry = getattr(chained, "entry", chained)
        try:
            item = json.loads(entry.detail)
        except (ValueError, TypeError):
            continue
        if not isinstance(item, dict) or item.get("event") != PLAN_EVENT:
            continue
        plan = _event_plan(item)
        if plan is None:
            return PlanReplay(current, by_call, streak, max(0, streak - 1), last_turn,
                              "TASK_PLAN_LOG_CONFLICT")
        key = (str(item.get("batch_id", "")), str(item.get("call_id", "")))
        if key in by_call:
            return PlanReplay(current, by_call, streak, max(0, streak - 1), last_turn,
                              "TASK_PLAN_LOG_DUPLICATE_EVENT")
        if current is not None and plan.version != current.version + 1:
            return PlanReplay(current, by_call, streak, max(0, streak - 1), last_turn,
                              "TASK_PLAN_LOG_CONFLICT")
        if current is None and plan.version != 1:
            return PlanReplay(current, by_call, streak, max(0, streak - 1), last_turn,
                              "TASK_PLAN_LOG_CONFLICT")
        content = content_fingerprint(plan)
        streak = streak + 1 if content == previous_content else 1
        previous_content = content
        current = plan
        by_call[key] = plan
        last_turn = plan.turn
    return PlanReplay(current, by_call, streak, max(0, streak - 1), last_turn, None)


def current_plan(entries: Iterable) -> TaskPlanV1 | None:
    """The last valid plan in the log, tolerant of a conflict the loop will stop on anyway."""
    plan: TaskPlanV1 | None = None
    for chained in entries:
        entry = getattr(chained, "entry", chained)
        try:
            item = json.loads(entry.detail)
        except (ValueError, TypeError):
            continue
        if not isinstance(item, dict) or item.get("event") != PLAN_EVENT:
            continue
        candidate = _event_plan(item)
        if candidate is not None:
            plan = candidate
    return plan


def render_plan(plan: TaskPlanV1) -> str:
    """The model-facing projection: ONE line, deterministic, and obviously non-authoritative.

    One line because it is rendered inside Z3's canonical JSON, where a newline would be escaped
    and the material would no longer be readable as the same bytes a reviewer sees.
    """
    parts = [f"task plan v{plan.version}"]
    parts.append(f"version={plan.version}")
    if plan.association_id:
        parts.append(f"association={plan.association_id}")
    rendered = []
    for step in plan.steps:
        depends = ",".join(step.depends_on) or "none"
        evidence = ",".join(step.evidence_refs) or "none"
        rendered.append(
            f"{step.step_id} [{step.status}] {step.description} "
            f"(depends_on: {depends}) (evidence: {evidence})"
        )
    parts.append(" | ".join(rendered) if rendered else "no steps")
    parts.append(
        "THIS IS THE MODEL'S DECLARATION OF PROGRESS, NOT AUTHORITY: DONE writes no Task DONE, "
        "admits no evidence and grants no budget, permission or acceptance; only Core decides."
    )
    return " — ".join(parts)


# ======================================================================================
# The trusted descriptor (default-hidden)
# ======================================================================================


def task_plan_descriptor(*, enabled: bool = False) -> ToolDescriptor:
    """The single trusted declaration for the model-facing plan tool.

    ``enabled=False`` (the default) keeps it out of the wire entirely: ``configured=False``
    makes ``callable_now`` False, and the manifest builder only offers callable tools. The
    session's Host gate passes ``enabled=True``; that is wiring, never a permission grant.
    """
    return ToolDescriptor(
        tool_id=TASK_PLAN_TOOL_ID,
        schema_version=1,
        effect_class=ToolEffectClass.PURE_READ,
        arguments=(
            ArgumentSpec("expected_version", "integer", True,
                "The plan version you last saw; the update is refused if it is stale (start at 0)."),
            ArgumentSpec("steps", "array", True,
                "Bounded plan steps: step_id (stable, <=64 bytes, no spaces/control chars), description "
                "(<=256 bytes), status (PENDING|IN_PROGRESS|DONE|BLOCKED|SUPERSEDED), depends_on "
                "(ids in this plan), evidence_refs (<=3 refs of <=64 bytes). DONE needs one ref. "
                "Omitting a prior step is refused unless supersede_omitted is true; then it is kept "
                "with status SUPERSEDED."),
            ArgumentSpec("supersede_omitted", "boolean", False,
                "True when a user correction replaces the plan; omitted prior steps are kept with "
                "status SUPERSEDED instead of being erased."),
        ),
        capabilities=("plan",),
        timeout_s=5,
        max_output_bytes=4096,
        concurrent_safe=False,
        resources=("session:plan",),
        visibility=Visibility.VISIBLE if enabled else Visibility.HIDDEN,
        source="runtime_task_plan",
        configured=enabled,
        unavailable_reason="" if enabled else "the task plan tool is not enabled for this deployment",
    )

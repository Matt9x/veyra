"""Restricted read-only subagent delegation (WP-22, ADR-0029).

Governance: ADR-0029 (`docs/adr/0029-readonly-subagent-delegation.md`, ACCEPTED).

What this module is -- and what it is deliberately NOT
-----------------------------------------------------
The subagent is a **delegated helper INSIDE the parent's run segment**, not a
second actor/runtime/session (ADR-0029 decision 1). ADR-0011's single-actor
invariant is maintained the same way it always was, with exactly one new piece
of topology: the parent can DELEGATE. Concretely, the subagent has:

    * the SAME event stream      -- its tool calls emit AUTHORIZATION_DECIDED
                                   (and the other frozen authorization kinds)
                                   through the WP-15 event sink the runner
                                   already owns; no new event kind is invented;
    * the SAME authorization layer -- every tool call is decided by
                                   `ToolRuntime.authorize` (the sole decision
                                   point), under the FORCED read-only profile;
    * the SAME settlement        -- execution/settlement stay runner-owned
                                   (WP-16); this module adds a record layer,
                                   never a second runner;
    * NO own run terminal state  -- nothing here can produce a
                                   TerminationRecord, a VerificationReport or
                                   any run-level verdict;
    * NO own verifier            -- veritas.verifier is not imported and cannot
                                   be reached from here;
    * NO own authority source    -- the profile is constructed by THIS module,
                                   cannot be passed in, and cannot widen.

Decision 2 -- READ-ONLY FORCED, not negotiable
----------------------------------------------
`delegate()` constructs the pure-read profile itself. The delegation API
accepts NO parameter that could widen capabilities: there is no profile
argument on `delegate()`/`DelegationRequest` (an attempt to smuggle one in is
refused by `extra="forbid"` at the model and by the signature at the API), and
`validate_pure_read_profile` refuses -- as a typed refusal -- any profile in
which a non-READ capability is not an explicit FORBIDDEN rule. The forced
profile allows READ and explicitly FORBIDS write/command/network/spawn_process,
so a write/command request through the delegation runtime is refused by the
policy layer with AUTHORIZATION_DECIDED DENIED event evidence (the FORBIDDEN
rule cannot be satisfied by any approval binding, ever). The write-collaboration
quadrant (independent worktree + parent serial merge) is NOT opened this wave.

Decision 3 -- NO SECOND DONE
----------------------------
A delegation result can never be a DONE/verdict. Structurally:

    * `record_result()` has no status/verdict parameter at all -- the only
      completion path lands on `DELEGATION_COMPLETED` carrying a result hash;
    * `DelegationStepOutcome` has no verdict field (`extra="forbid"`);
    * the conclusion vocabulary (`DelegationStatus`) is prefixed
      `DELEGATION_` and an import-time guard refuses any value that could
      collide with `TerminationKind` or `VerificationConclusion`;
    * `resolve_delegation_status()` is the ONE funnel through which any
      model-proposed "conclusion" string may pass; a run terminal-state or
      verifier vocabulary item is refused with `SecondDoneRefused`.

The parent treats a delegation result as CANDIDATE EVIDENCE material only; the
parent's DONE stays verifier-only. Negative control: a DONE declaration attempt
is refused and the parent's task state is untouched.

Decisions 4+5 -- the delegation record is an audit fact; fork boundary only
--------------------------------------------------------------------------
Each delegation persists one record (see `DelegationLedger`): parent task and
session, the fork-point event id (the reserved anchor), the input digest, the
independent budget slice, the forced profile, and -- on completion -- the
result hash and conclusion status. The record lives in the TASK-STATE FILE
AREA (same journal/checkpoint pattern as `journal.json`/`checkpoint.json`,
written atomically), NOT in the event stream, for reasons documented on
`DelegationLedger`. The fork boundary is defined only: the fork point is an
event id; the before-fork history is addressed by the WP-08a identity
(range + source_hash, read-only rebuild) and is never written back. Full
fork/archive sessions are out of scope (they need their own ADR).

Decision 6 -- H6 UNPROVEN
-------------------------
This module delivers capability and safety boundaries only. It makes NO quality
claim: whether a read-only subagent beats its token/coordination cost is H6 and
requires a pre-registered experiment before any benefit may be announced.

The WP-24 seam
--------------
`delegate()` -> `build_delegation_runtime()` -> `run_delegation(record, runtime,
step=...)` -> `record_result()`. WP-24 wires the runner: it supplies the
per-turn `step` callable (assemble the subagent's context, request its
decision, execute tool calls through the given runtime) and the event sink;
the budget slice, the read-only enforcement and the record ledger stay HERE.
Delegations are serial (ADR-0029: no parallelism claim this wave).

Pure logic: no wall clock anywhere -- records are content-deterministic (time
is recoverable from the event stream through the fork-point anchor), the same
determinism discipline `transcript_rebuild` uses.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Callable

from pydantic import Field, StrictInt, StrictStr, model_validator

from .contracts import StrictModel, TerminationKind, VerificationConclusion
from .permission_profile import (
    AuthorizationKind,
    AuthorizationOutcome,
    Capability,
    PermissionProfileV2,
    PermissionRule,
)
from .persistence import write_json_atomic
from .tools import ToolRuntime
from .transcript_rebuild import TranscriptError, rebuild

DELEGATION_SCHEMA_VERSION = "v1"

# Domain separators (runner's PC-03 discipline): a delegation digest is never
# interchangeable with a tool-args digest, a plan digest or a transcript hash.
INPUT_DIGEST_DOMAIN = b"veritas.delegation-input.v1\x00"
RESULT_DIGEST_DOMAIN = b"veritas.delegation-result.v1\x00"
DELEGATION_ID_DOMAIN = b"veritas.delegation-id.v1\x00"
RECORD_DIGEST_DOMAIN = b"veritas.delegation-record.v1\x00"

# The forced profile's OWN policy_version (a profile-author field, NOT the
# frozen ExecutionPlan.policy_version literal in contracts.py).
FORCED_PROFILE_POLICY_VERSION = "v2-readonly-delegation"

DELEGATION_LEDGER_FILENAME = "delegations.json"
DELEGATION_LEDGER_SCHEMA_VERSION = "v1"


# =============================================================================
# Typed refusals. Every boundary this module owns refuses with a typed error,
# never with a silent downgrade.
# =============================================================================


class DelegationRefused(RuntimeError):
    """A delegation request crossed a boundary this module owns."""

    code = "DELEGATION_REFUSED"


class ProfileWideningRefused(DelegationRefused):
    """A profile that could widen capabilities beyond pure read (ADR-0029 #2)."""

    code = "PROFILE_WIDENING_REFUSED"


class BudgetSliceRefused(DelegationRefused):
    """The budget slice is invalid, or a step consumed beyond it."""

    code = "BUDGET_SLICE_REFUSED"


class RuntimeSeamRefused(DelegationRefused):
    """The runtime is not built exactly for this delegation's forced profile."""

    code = "RUNTIME_SEAM_REFUSED"


class ForkPointRefused(DelegationRefused):
    """The fork-point event id does not anchor a valid before-fork boundary."""

    code = "FORK_POINT_REFUSED"


class SecondDoneRefused(DelegationRefused):
    """A run terminal-state / verifier conclusion was offered as a delegation
    conclusion (ADR-0029 #3: no second DONE)."""

    code = "SECOND_DONE_REFUSED"


class DelegationStateRefused(DelegationRefused):
    """A record transition that does not exist (e.g. recording a result twice)."""

    code = "DELEGATION_STATE_REFUSED"


class DelegationLedgerError(DelegationRefused):
    """The persisted delegation ledger is unreadable, inconsistent or contested."""

    code = "DELEGATION_LEDGER_ERROR"


# =============================================================================
# Conclusion vocabulary (ADR-0029 #3). Every value is prefixed DELEGATION_ so
# it cannot collide with a run terminal state; the import-time guard below
# turns that convention into a hard failure if it is ever violated.
# =============================================================================


class DelegationStatus(StrEnum):
    """The delegation's OWN conclusion vocabulary.

    Deliberately NOT the run vocabulary: these are statuses of a DELEGATED
    HELPER, and none of them can be read as a run terminal state or a verifier
    conclusion. `DELEGATION_SLICE_SPENT` is deliberately not spelled
    "BUDGET_EXHAUSTED" -- that word belongs to the run's `TerminationKind`.
    """

    DELEGATION_PENDING = "DELEGATION_PENDING"          # record written, not yet run
    DELEGATION_COMPLETED = "DELEGATION_COMPLETED"      # result recorded (candidate evidence)
    DELEGATION_SLICE_SPENT = "DELEGATION_SLICE_SPENT"  # slice exhausted; subagent only; no result


# The run-level vocabulary a delegation conclusion must never collide with:
# how a RUN ended (`TerminationKind`) and what the VERIFIER concluded
# (`VerificationConclusion`). A `DELEGATION_*` prefix makes a collision
# impossible by construction; this guard makes it impossible by enforcement.
_RUN_TERMINAL_VOCABULARY: frozenset[str] = frozenset(
    {kind.value for kind in TerminationKind} | {conclusion.value for conclusion in VerificationConclusion}
)
for _status in DelegationStatus:
    if _status.value in _RUN_TERMINAL_VOCABULARY:
        raise RuntimeError(
            f"DelegationStatus.{_status.name} collides with the run terminal-state "
            "vocabulary (ADR-0029 decision 3: no second DONE) -- fix the vocabulary"
        )


def resolve_delegation_status(proposed: object) -> DelegationStatus:
    """The ONE funnel for any model-proposed "conclusion" string.

    WP-24's wiring must route any status the SUBAGENT proposes through here
    before it can become a record status. A run terminal-state or verifier
    conclusion (``DONE``, ``PASS``, ``BUDGET_EXHAUSTED``, ... in any casing)
    is refused with :class:`SecondDoneRefused`; anything else that is not a
    ``DelegationStatus`` value is refused with :class:`DelegationStateRefused`.
    There is no coercion path from the run vocabulary into this module.
    """
    if isinstance(proposed, DelegationStatus):
        return proposed
    candidate = str(proposed).strip().upper()
    if candidate in _RUN_TERMINAL_VOCABULARY:
        raise SecondDoneRefused(
            f"{proposed!r} is run terminal-state / verifier vocabulary; a delegation "
            "conclusion can never carry it (ADR-0029 decision 3: the parent's DONE "
            "stays verifier-only)"
        )
    try:
        return DelegationStatus(candidate)
    except ValueError as error:
        raise DelegationStateRefused(
            f"{proposed!r} is not a delegation status; delegation conclusions are "
            f"limited to {[status.value for status in DelegationStatus]}"
        ) from error


# =============================================================================
# Digests (the plan_digest / binding_hash canonical-JSON idiom, domain-separated)
# =============================================================================


def _canonical(value: Any) -> str:
    """Canonical JSON: sorted keys, compact separators, STRICT serializability.

    No ``default=str`` escape hatch: a delegation brief or result that cannot
    be canonically digested cannot be audited, so it is refused rather than
    silently stringified.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def input_digest(brief: dict[str, Any]) -> str:
    """The identity of the delegated brief (canonical-JSON sha256, domain-separated)."""
    try:
        encoded = _canonical(brief).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise DelegationRefused(
            f"delegation brief must be canonical-JSON serializable: {error}"
        ) from error
    return hashlib.sha256(INPUT_DIGEST_DOMAIN + encoded).hexdigest()


def result_digest(result: dict[str, Any]) -> str:
    """The identity of a delegation result payload (candidate evidence, hashed).

    Identical result payloads hash identically; ANY alteration moves the hash,
    which is what lets the parent detect a mutated result against the record.
    """
    try:
        encoded = _canonical(result).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise DelegationRefused(
            f"delegation result must be canonical-JSON serializable: {error}"
        ) from error
    return hashlib.sha256(RESULT_DIGEST_DOMAIN + encoded).hexdigest()


# =============================================================================
# The FORCED read-only profile (ADR-0029 decision 2)
# =============================================================================


def forced_read_only_profile() -> PermissionProfileV2:
    """Construct the pure-read delegation profile. Fresh instance every call.

    READ is allowed (unscoped: the subagent reads the parent's workspace --
    that is the read-only quadrant). Every other capability carries an EXPLICIT
    FORBIDDEN rule: a FORBIDDEN verdict cannot be satisfied by any approval
    binding, so even a confused operator approval can never open a write, a
    command, the network or a process spawn through a delegation. Legacy gates
    (sensitive paths, path confinement) still tighten on top, unchanged.
    """
    return PermissionProfileV2(
        policy_version=FORCED_PROFILE_POLICY_VERSION,
        rules=[
            PermissionRule(id="delegation-read-allow", capabilities=[Capability.READ], authorization=AuthorizationKind.ALLOW),
            PermissionRule(id="delegation-write-forbidden", capabilities=[Capability.WRITE], authorization=AuthorizationKind.FORBIDDEN),
            PermissionRule(id="delegation-command-forbidden", capabilities=[Capability.COMMAND], authorization=AuthorizationKind.FORBIDDEN),
            PermissionRule(id="delegation-network-forbidden", capabilities=[Capability.NETWORK], authorization=AuthorizationKind.FORBIDDEN),
            PermissionRule(id="delegation-spawn-forbidden", capabilities=[Capability.SPAWN_PROCESS], authorization=AuthorizationKind.FORBIDDEN),
        ],
    )


def is_pure_read_profile(profile: PermissionProfileV2) -> bool:
    """True iff no rule in the profile could WIDEN capabilities beyond read.

    A rule is delegation-safe iff it touches READ only, or is an explicit
    FORBIDDEN (which can only narrow). Any PROMPT or ALLOW touching
    write/command/network/spawn_process widens (a PROMPT is satisfiable by an
    approval binding) and is therefore not delegation-safe.
    """
    for rule in profile.rules:
        capabilities = set(rule.capabilities)
        if capabilities <= {Capability.READ}:
            continue
        if rule.authorization is AuthorizationKind.FORBIDDEN:
            continue
        return False
    return True


def validate_pure_read_profile(profile: PermissionProfileV2) -> None:
    """Refuse, with a typed refusal, any profile that could widen capabilities."""
    if not isinstance(profile, PermissionProfileV2):
        raise ProfileWideningRefused(
            f"a delegation profile must be a PermissionProfileV2, got {type(profile).__name__}"
        )
    if not is_pure_read_profile(profile):
        widening = sorted(
            {
                capability.value
                for rule in profile.rules
                if rule.authorization is not AuthorizationKind.FORBIDDEN
                for capability in rule.capabilities
                if capability is not Capability.READ
            }
        )
        raise ProfileWideningRefused(
            "a delegation profile is FORCED read-only (ADR-0029 decision 2): no rule "
            f"may prompt or allow a non-READ capability, found: {widening}"
        )


# =============================================================================
# The delegation models
# =============================================================================


class DelegationBudget(StrictModel):
    """The subagent's OWN budget slice (ADR-0029 #4: independent,记账隔离).

    Exhaustion affects ONLY the subagent: the parent's budget ledger is never
    an input to this module. There is deliberately no upper bound tied to a
    parent budget here -- the slice is a plain, self-contained accounting fact.
    """

    max_tool_calls: StrictInt = Field(gt=0)
    max_model_requests: StrictInt = Field(gt=0)


class DelegationRequest(StrictModel):
    """What the PARENT provides to delegate one read-only work unit.

    Deliberately absent from this model: any profile (the API constructs the
    forced one), any capability/tool list, any parent budget reference, any
    verdict-shaped field. ``extra="forbid"`` refuses an attempt to smuggle any
    of them in.
    """

    parent_task_id: StrictStr = Field(min_length=1)
    parent_session_id: StrictStr = Field(min_length=1)
    # The reserved fork anchor: the id of the event in the parent's stream at
    # which this delegation forks (ADR-0029 #5). Before-fork history is
    # immutable and read-only; this id is where the boundary is proven.
    fork_point_event_id: StrictStr = Field(min_length=1)
    # The delegated brief (objective, scope hints). Digested into input_digest;
    # must be canonical-JSON serializable or the delegation cannot be audited.
    brief: dict[str, Any] = Field(default_factory=dict)
    budget_slice: DelegationBudget

    @model_validator(mode="after")
    def _brief_must_be_auditable(self) -> "DelegationRequest":
        input_digest(self.brief)  # raises DelegationRefused on non-serializable briefs
        return self


class DelegationRecord(StrictModel):
    """One delegation as an audit fact (ADR-0029 #4).

    Content-deterministic: no wall-clock field. Two identical requests produce
    byte-identical records and therefore the same delegation id (idempotent
    replay, the same discipline as admission's `idempotent_replay`). The
    record anchors into the event stream through `fork_point_event_id`, which
    is where time and order are recoverable from.

    The record can never carry a verdict: there is no verified/conclusion/
    terminal field, `result` is CANDIDATE EVIDENCE data locked to
    `result_digest`, and `status` speaks only `DelegationStatus`.
    """

    schema_version: StrictStr = DELEGATION_SCHEMA_VERSION
    delegation_id: StrictStr = Field(min_length=1)
    parent_task_id: StrictStr = Field(min_length=1)
    parent_session_id: StrictStr = Field(min_length=1)
    fork_point_event_id: StrictStr = Field(min_length=1)
    input_digest: StrictStr = Field(min_length=1)
    budget_slice: DelegationBudget
    # The FORCED pure-read profile, embedded so the record is self-contained
    # and replayable without re-deriving what the subagent was allowed to do.
    profile: PermissionProfileV2
    status: DelegationStatus = DelegationStatus.DELEGATION_PENDING
    # The result payload and its hash arrive together, only via record_result().
    result: dict[str, Any] | None = None
    result_digest: StrictStr | None = None
    refusal_code: StrictStr | None = None
    refusal_detail: StrictStr | None = None

    @model_validator(mode="after")
    def _result_and_digest_are_locked_together(self) -> "DelegationRecord":
        if (self.result is None) != (self.result_digest is None):
            raise ValueError("a delegation result and its hash arrive together, or not at all")
        if self.result is not None and self.result_digest != result_digest(self.result):
            raise ValueError(
                "the recorded result does not match its hash: a tampered delegation "
                "record is refused, not replayed"
            )
        return self

    @property
    def fork_point(self) -> str:
        """The fork-boundary anchor (ADR-0029 #5): the event id this delegation
        forks at. Validate it against the parent transcript with
        `fork_boundary()` when the transcript is available."""
        return self.fork_point_event_id

    @property
    def record_digest(self) -> str:
        """The record's own identity (canonical JSON, domain-separated)."""
        payload = self.model_dump(mode="json")
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(RECORD_DIGEST_DOMAIN + encoded).hexdigest()


def _delegation_id(request: DelegationRequest, profile: PermissionProfileV2) -> str:
    """Content-derived id: identical request -> identical id -> idempotent replay."""
    material = {
        "parent_task_id": request.parent_task_id,
        "parent_session_id": request.parent_session_id,
        "fork_point_event_id": request.fork_point_event_id,
        "input_digest": input_digest(request.brief),
        "budget_slice": request.budget_slice.model_dump(mode="json"),
        "profile_binding_hash": profile.binding_hash,
    }
    encoded = json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"delg-{hashlib.sha256(DELEGATION_ID_DOMAIN + encoded).hexdigest()[:16]}"


# =============================================================================
# The delegation API (the WP-24 seam)
# =============================================================================


def delegate(
    request: DelegationRequest,
    *,
    ledger: "DelegationLedger | None" = None,
    transcript: Any = None,
) -> DelegationRecord:
    """Open a delegation: construct the FORCED profile and write the record.

    There is deliberately NO profile parameter and NO capability parameter --
    an attempt to pass one is a TypeError at this signature and an
    ``extra="forbid"`` rejection on :class:`DelegationRequest`. The profile is
    constructed HERE, pure read, and embedded in the record.

    ``transcript`` (optional, read-only use): when the parent's event stream
    is available, the fork-point anchor is validated against it BEFORE any
    record is written; an unanchorable fork point refuses the delegation.

    ``ledger`` (optional): when given, the record is persisted in the
    task-state area. Identical requests are idempotent replays (same
    content-derived id, one record).
    """
    if not isinstance(request, DelegationRequest):
        raise DelegationRefused(
            f"delegate() takes a DelegationRequest, got {type(request).__name__}; "
            "the API accepts no profile or capability parameter"
        )
    if transcript is not None:
        locate_fork_point(request.fork_point_event_id, transcript)
    profile = forced_read_only_profile()
    record = DelegationRecord(
        delegation_id=_delegation_id(request, profile),
        parent_task_id=request.parent_task_id,
        parent_session_id=request.parent_session_id,
        fork_point_event_id=request.fork_point_event_id,
        input_digest=input_digest(request.brief),
        budget_slice=request.budget_slice,
        profile=profile,
    )
    if ledger is not None:
        return ledger.append(record)
    return record


@dataclass(frozen=True)
class DelegationTurn:
    """What ONE delegated turn is handed: the record, the runtime, the spend.

    ``consumed`` is the spend BEFORE this turn; the wiring computes what
    remains against ``record.budget_slice``. There is nothing here a turn
    could use to reach the parent's state, the verifier or a wider profile.
    """

    record: DelegationRecord
    runtime: ToolRuntime
    consumed: "DelegationConsumption"


class DelegationConsumption(StrictModel):
    """The running consumption of one delegation's slice."""

    tool_calls: StrictInt = Field(default=0, ge=0)
    model_requests: StrictInt = Field(default=0, ge=0)

    def remaining(self, budget: DelegationBudget) -> "DelegationConsumption":
        return DelegationConsumption(
            tool_calls=max(0, budget.max_tool_calls - self.tool_calls),
            model_requests=max(0, budget.max_model_requests - self.model_requests),
        )


class DelegationStepOutcome(StrictModel):
    """What one delegated turn reports: units consumed, nothing else.

    There is NO verdict field (`extra="forbid"` refuses one): whatever the
    subagent "concluded" is either free-text ``note`` (data, never a verdict)
    or it flows through `resolve_delegation_status()` and gets refused there.
    """

    tool_calls: StrictInt = Field(default=0, ge=0)
    model_requests: StrictInt = Field(default=0, ge=0)
    note: StrictStr = ""


def build_delegation_runtime(
    record: DelegationRecord,
    repo_root: Any,
    *,
    event_sink: Callable[[Any], None] | None = None,
) -> ToolRuntime:
    """Build the ONE runtime the subagent's tool calls may ride through.

    The runtime is constructed WITH the record's forced profile (guard mode:
    the receipt guard arms, so nothing executes outside authorize()/call())
    and with the narrowest legacy booleans (`allow_writes=False`,
    `allow_commands=False`), so the read-only boundary holds at BOTH layers.
    ``event_sink`` is the parent's sink: the subagent's authorization events
    land in the SAME event stream (ADR-0029 #1), under the frozen kinds.
    """
    validate_pure_read_profile(record.profile)
    return ToolRuntime(
        Path(repo_root),
        allow_writes=False,
        allow_commands=False,
        permission_profile=record.profile,
        event_sink=event_sink,
    )


def validate_delegation_runtime(record: DelegationRecord, runtime: object) -> None:
    """Prove the runtime is built EXACTLY for this delegation. Fail closed.

    Refuses: a legacy runtime (no profile -> no guard -> no delegation), a
    runtime built under any profile other than the record's forced one
    (binding-hash equality), and any runtime whose profile does not DENY every
    non-READ capability. A wider runtime can never enter `run_delegation`.
    """
    if not isinstance(runtime, ToolRuntime):
        raise RuntimeSeamRefused(
            f"the delegation seam takes a ToolRuntime, got {type(runtime).__name__}"
        )
    validate_pure_read_profile(record.profile)
    expected = record.profile.binding_hash
    read_decision = runtime.profile_decision(Capability.READ)
    if read_decision is None:
        raise RuntimeSeamRefused(
            "a delegation rides a GUARDED runtime (constructed with the forced "
            "profile); a legacy runtime has no receipt guard and is refused"
        )
    if read_decision.binding_hash != expected:
        raise RuntimeSeamRefused(
            "the runtime's active profile is not this record's forced read-only "
            f"profile (binding hash mismatch: {read_decision.binding_hash[:12]} "
            f"!= {expected[:12]})"
        )
    for capability in (Capability.WRITE, Capability.COMMAND, Capability.NETWORK, Capability.SPAWN_PROCESS):
        decision = runtime.profile_decision(capability)
        if (
            decision is None
            or decision.binding_hash != expected
            or decision.outcome not in (AuthorizationOutcome.FORBIDDEN, AuthorizationOutcome.DENIED)
        ):
            raise RuntimeSeamRefused(
                "the delegation runtime must DENY every non-READ capability; "
                f"{capability.value} is "
                f"{decision.outcome.value if decision is not None else 'undecided'}"
            )


def run_delegation(
    record: DelegationRecord,
    runtime: ToolRuntime,
    *,
    step: Callable[[DelegationTurn], "DelegationStepOutcome | None"],
    ledger: "DelegationLedger | None" = None,
) -> DelegationRecord:
    """Execute the delegated work loop under the record's budget slice.

    ``step`` is WP-24's wiring: it performs ONE delegated turn (assemble the
    subagent's context, request its decision, execute tool calls through
    ``runtime``) and returns a :class:`DelegationStepOutcome` reporting the
    units it consumed, or ``None`` when the subagent stopped. The loop is
    provably terminating: every turn must consume at least one model request,
    so the slice's `max_model_requests` bounds the iteration count.

    Outcomes:
        * step returns None        -> the record stays PENDING; the runner
          assembles the candidate-evidence payload and calls `record_result()`.
        * the slice runs out       -> the record closes as
          DELEGATION_SLICE_SPENT (the SUBAGENT's slice only; the parent's
          budget is not an input to this function and cannot be touched).
        * the seam is not exactly this delegation's -> typed refusal, nothing
          runs.

    Serial by construction (ADR-0029: no parallel delegation this wave): one
    loop, one runtime, one record.
    """
    validate_delegation_runtime(record, runtime)
    record = _reconciled(record, ledger)
    if record.status is not DelegationStatus.DELEGATION_PENDING:
        raise DelegationStateRefused(
            f"delegation {record.delegation_id} is {record.status.value}; only a "
            "PENDING delegation can run"
        )
    consumed = DelegationConsumption()
    while True:
        if consumed.remaining(record.budget_slice).model_requests < 1:
            spent = record.model_copy(update={"status": DelegationStatus.DELEGATION_SLICE_SPENT})
            if ledger is not None:
                ledger.update(spent)
            return spent
        outcome = step(DelegationTurn(record=record, runtime=runtime, consumed=consumed))
        if outcome is None:
            return record
        if not isinstance(outcome, DelegationStepOutcome):
            raise BudgetSliceRefused(
                "a delegated turn reports a DelegationStepOutcome (units consumed), "
                f"got {type(outcome).__name__}"
            )
        if outcome.model_requests < 1:
            raise BudgetSliceRefused(
                "a delegated turn consumes at least one model request; a turn that "
                "consumes none is not a delegated turn (and would loop forever)"
            )
        projected = DelegationConsumption(
            tool_calls=consumed.tool_calls + outcome.tool_calls,
            model_requests=consumed.model_requests + outcome.model_requests,
        )
        remaining = record.budget_slice
        if (
            projected.model_requests > remaining.max_model_requests
            or projected.tool_calls > remaining.max_tool_calls
        ):
            raise BudgetSliceRefused(
                f"delegated turn consumed beyond the slice "
                f"({projected.model_requests}/{remaining.max_model_requests} model "
                f"requests, {projected.tool_calls}/{remaining.max_tool_calls} tool calls)"
            )
        consumed = projected


def _reconciled(record: DelegationRecord, ledger: "DelegationLedger | None") -> DelegationRecord:
    """The LEDGER is the authority when one is attached.

    An in-memory record goes stale the moment the ledger advanced it (another
    close path, another process replaying the same task dir). Every state
    check therefore runs against the PERSISTED record; a supplied record whose
    content disagrees with the ledger is a contested audit fact and is refused.
    """
    if ledger is None:
        return record
    current = ledger.get(record.delegation_id)
    if current is None:
        raise DelegationLedgerError(
            f"delegation {record.delegation_id} is not recorded; delegate() must "
            "append it before it can be run or closed"
        )

    def frozen_identity(candidate: DelegationRecord) -> dict:
        # The fields the closing paths legitimately advance are normalized
        # away; everything else must match the ledger byte for byte.
        dump = candidate.model_dump(mode="json")
        dump["status"] = DelegationStatus.DELEGATION_PENDING.value
        dump["result"] = None
        dump["result_digest"] = None
        return dump

    if frozen_identity(current) != frozen_identity(record):
        raise DelegationLedgerError(
            f"the supplied record does not match the recorded delegation "
            f"{record.delegation_id}; the ledger is the authority"
        )
    return current


def record_result(
    record: DelegationRecord,
    *,
    result: dict[str, Any],
    ledger: "DelegationLedger | None" = None,
) -> DelegationRecord:
    """Close the delegation with its result -- CANDIDATE EVIDENCE, hashed.

    There is NO status parameter and NO verdict parameter: this is the only
    completion path and it always lands on `DELEGATION_COMPLETED`. The result
    is data for the PARENT to weigh (the parent's DONE stays verifier-only);
    it carries no authority of its own. A second result is refused -- history
    is recorded once, like every other ledger in this codebase.

    The ledger is the authority when one is attached (see `_reconciled`): a
    stale in-memory copy cannot record over an already-closed delegation.
    """
    record = _reconciled(record, ledger)
    if record.status is not DelegationStatus.DELEGATION_PENDING:
        raise DelegationStateRefused(
            f"delegation {record.delegation_id} is {record.status.value}; a result "
            "can be recorded once, on a PENDING delegation"
        )
    if not isinstance(result, dict):
        raise DelegationRefused(
            "a delegation result is a candidate-evidence dict, not a verdict object; "
            f"got {type(result).__name__}"
        )
    digest = result_digest(result)
    closed = record.model_copy(
        update={
            "result": result,
            "result_digest": digest,
            "status": DelegationStatus.DELEGATION_COMPLETED,
        }
    )
    if ledger is not None:
        ledger.update(closed)
    return closed


def verify_delegation_result(record: DelegationRecord) -> bool:
    """Does the record's embedded result still match its hash?

    The parent re-runs this on any record it is about to weigh as evidence:
    a result that was altered after the fact no longer matches
    `result_digest` and is refused as evidence, not trusted.
    """
    if record.result is None or record.result_digest is None:
        return False
    try:
        return result_digest(record.result) == record.result_digest
    except DelegationRefused:
        return False


# =============================================================================
# Fork boundary (ADR-0029 #5): the boundary ONLY, read-only, no write-back
# =============================================================================


class ForkBoundary(StrictModel):
    """The proven boundary of one delegation's fork.

    ``before_fork_source_hash`` is the WP-08a identity of the before-fork
    history (covered range + source_hash): the history BEFORE the fork point
    is immutable and can be re-verified at any time by rebuilding it -- which
    is a READ, never a write. The after-fork transcript is a new sequence;
    nothing here appends to, or rewrites, the parent's.
    """

    fork_point_event_id: StrictStr
    fork_sequence: StrictInt
    covered_start: StrictInt
    covered_end: StrictInt
    before_fork_source_hash: StrictStr


def locate_fork_point(fork_point_event_id: str, transcript: Any) -> ForkBoundary:
    """Validate a fork-point event id against a transcript, read-only.

    The transcript is the store's `typed_events()` shape (or any mapping list
    carrying ``event_id`` / ``sequence`` / ``kind`` / ``payload``). Refuses:
    an empty transcript, an id that is not in it, a duplicated id, and a
    before-fork range that is not contiguous (a fingerprint over a gapped
    history would silently claim to cover events it never saw).
    """
    events = list(transcript)
    if not events:
        raise ForkPointRefused("cannot anchor a fork point in an empty transcript")
    located = [event for event in events if str(event.get("event_id", "")) == str(fork_point_event_id)]
    if not located:
        raise ForkPointRefused(
            f"fork point {fork_point_event_id!r} is not an event id in this transcript; "
            "a delegation forks AT an event, never at a guess"
        )
    if len(located) > 1:
        raise ForkPointRefused(
            f"fork point {fork_point_event_id!r} is ambiguous (duplicated event id)"
        )
    fork_sequence = int(located[0]["sequence"])
    start = min(int(event["sequence"]) for event in events)
    try:
        fragment = rebuild(events, start=start, end=fork_sequence)
    except TranscriptError as error:
        raise ForkPointRefused(
            f"the before-fork history is not a contiguous range: {error}"
        ) from error
    return ForkBoundary(
        fork_point_event_id=str(fork_point_event_id),
        fork_sequence=fork_sequence,
        covered_start=start,
        covered_end=fork_sequence,
        before_fork_source_hash=fragment.source_hash,
    )


def fork_boundary(record: DelegationRecord, transcript: Any) -> ForkBoundary:
    """The record's fork boundary, validated against the parent transcript.

    Read-only use of the WP-08a rebuild machinery: the transcript is never
    mutated (rebuild works on copies), the before-fork history is addressed by
    its identity triple, and nothing is written back to the parent stream.
    """
    return locate_fork_point(record.fork_point, transcript)


# =============================================================================
# Persistence: the task-state area, the journal/checkpoint pattern
# =============================================================================


# WHY THE TASK-STATE FILE AREA AND NOT THE EVENT STREAM (ADR-0029 #4):
#
# 1. The typed event vocabulary is FROZEN at 23 kinds and no existing kind
#    honestly carries a delegation record: AUTHORIZATION_DECIDED is a
#    per-tool-invocation record (requires invocation_id + tool), and
#    EXPERIENCE_RECORDED means the experience-review layer recorded an
#    experience. Overloading either would fork a frozen schema's meaning and
#    poison every existing replay consumer. Inventing a 22nd kind is out of
#    WP-22's whitelist (events.py is frozen); per the ADR, the record
#    therefore lives beside the other task-scoped decision records.
# 2. A delegation spans MANY events and belongs to the TASK (it survives the
#    run that produced it), exactly like journal.json / checkpoint.json --
#    same area, same atomic-write pattern (temp file + fsync + replace).
# 3. REPLAYABILITY is kept without a new kind: each record anchors into the
#    stream through `fork_point_event_id` (the reserved anchor), and the
#    records themselves are content-deterministic and hash-locked, so a
#    re-read either reproduces the records exactly or refuses loudly.
class DelegationLedger:
    """The delegation records of one task, persisted in the task-state area.

    One JSON file (`delegations.json`) beside the journal/checkpoint files of
    the same task directory, written atomically via `write_json_atomic`.
    Append for new delegations, forward-only status transitions, idempotent
    replay for byte-identical duplicates, and a loud refusal for anything
    else -- including a record that was tampered with on disk (the digest
    lock in :class:`DelegationRecord` makes re-validation refuse it).
    """

    def __init__(self, task_dir: Any) -> None:
        self._path = Path(task_dir) / DELEGATION_LEDGER_FILENAME

    @property
    def path(self) -> Path:
        return self._path

    def records(self) -> list[DelegationRecord]:
        """Every record, re-validated through the model. Replay fails LOUDLY."""
        if not self._path.exists():
            return []
        try:
            payload = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise DelegationLedgerError(f"delegation ledger is unreadable: {error}") from error
        if not isinstance(payload, dict) or payload.get("schema_version") != DELEGATION_LEDGER_SCHEMA_VERSION:
            raise DelegationLedgerError(
                f"delegation ledger schema is not {DELEGATION_LEDGER_SCHEMA_VERSION!r}"
            )
        entries = payload.get("records", [])
        if not isinstance(entries, list):
            raise DelegationLedgerError("delegation ledger records are not a list")
        try:
            return [DelegationRecord.model_validate(entry) for entry in entries]
        except Exception as error:  # noqa: BLE001 - a tampered ledger is an audit incident
            raise DelegationLedgerError(
                f"delegation ledger failed re-validation (tampered or corrupt): {error}"
            ) from error

    def get(self, delegation_id: str) -> DelegationRecord | None:
        for record in self.records():
            if record.delegation_id == delegation_id:
                return record
        return None

    def append(self, record: DelegationRecord) -> DelegationRecord:
        """Record a NEW delegation. Byte-identical duplicates replay idempotently."""
        validate_pure_read_profile(record.profile)
        existing = self.get(record.delegation_id)
        if existing is not None:
            if existing.model_dump(mode="json") == record.model_dump(mode="json"):
                return existing  # idempotent replay: same request, same record
            raise DelegationLedgerError(
                f"delegation id {record.delegation_id} is already recorded with "
                "different content; delegation ids are content-derived and immutable"
            )
        records = self.records()
        records.append(record)
        self._write(records)
        return record

    def update(self, record: DelegationRecord) -> DelegationRecord:
        """Close a recorded delegation. Transitions are forward-only."""
        records = self.records()
        for index, existing in enumerate(records):
            if existing.delegation_id != record.delegation_id:
                continue
            allowed = {DelegationStatus.DELEGATION_COMPLETED, DelegationStatus.DELEGATION_SLICE_SPENT}
            if existing.status is not DelegationStatus.DELEGATION_PENDING:
                raise DelegationLedgerError(
                    f"delegation {record.delegation_id} is already "
                    f"{existing.status.value}; recorded history is not rewritten"
                )
            if record.status not in allowed:
                raise DelegationLedgerError(
                    f"illegal transition {existing.status.value} -> {record.status.value}"
                )
            records[index] = record
            self._write(records)
            return record
        raise DelegationLedgerError(
            f"unknown delegation id {record.delegation_id}; append the record first"
        )

    def _write(self, records: list[DelegationRecord]) -> None:
        write_json_atomic(
            self._path,
            {
                "schema_version": DELEGATION_LEDGER_SCHEMA_VERSION,
                "records": [record.model_dump(mode="json") for record in records],
            },
        )

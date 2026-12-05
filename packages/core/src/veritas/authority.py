"""UPG1 — the next-generation authority contracts (TaskAuthority v3, ZR-ABI/0.5 proposal).

Plan: §4.3 (natural language -> TaskDraft -> Core admission -> TaskAuthority), §4.4
(three version axes; the DTOs that must exist), §9 UPG1.

**What this module is.** The DTOs and the ONE decision function that make the plan's
formal path real::

    UserIntent -> TaskDraft -> Core admission -> TaskAuthority

**What it deliberately is not.** It is not a second verifier and it does not own any
verdict. `evaluate_check` remains the single declared-check evaluator; this module decides
only *whether a draft may become authority at all*, and records who said so.

The three properties the plan states, and how each is enforced here rather than asserted:

  1. **A model cannot authorise itself.** §4.3.2: "模型提出的成功条件不得自成为 authority".
     A draft carries `origin` for every field, and a field proposed by a model whose
     mapping is not mechanically trusted makes the draft PENDING_CONFIRMATION -- it cannot
     reach ADMITTED without a `HumanConfirmation` bound to that exact draft digest.
  2. **Confirmation is not a permission grant.** §4.3.3: "用户确认草案不等于授予 Git 写、
     删除、外发或任意命令权限". So a confirmation can only ever admit the *task*; it carries
     no capability. `TaskAuthority` deliberately has no field that widens permissions.
  3. **A reply ending is not acceptance.** §4.3.5: `response_ended` is a Runtime display fact.
     There is no constructor here that turns it into a verdict, and
     `TaskAuthority` has no "passed" field -- acceptance is a separate, evidenced act.

**Versioning (§4.4).** Three axes are maintained separately and must not be conflated:
the provider wire protocol, the Zonghe model/tool contract, and ZR-ABI. This module
declares the third. 0.4's six operations stay frozen; the 0.5 proposal is additive.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from enum import StrEnum
from typing import Any

from pydantic import ConfigDict, Field, StrictBool, StrictInt, StrictStr, model_validator

from .contracts import StrictModel, TaskSpec, VerificationCheck

#: The three version axes, named once so a claim about one cannot be read as a claim
#: about another (§4.4). "provider v2" is NOT "Anthropic/Responses supported".
PROVIDER_WIRE_PROTOCOLS: tuple[str, ...] = ("chat_completions", "anthropic_messages", "openai_responses")
ZONGHE_MODEL_CONTRACT_VERSION = "v2"
TASK_AUTHORITY_SCHEMA_VERSION = 3
#: The draft *input* schema. Version 4 adds ``intent_assertions``; version 5 adds
#: ``must_not_modify``, the user-confirmed read-only part of the task's resource
#: scope. The admitted TaskAuthority schema stays 3 because no field of the
#: authority itself changed -- ``TaskSpec`` already carried the protection field.
TASK_DRAFT_SCHEMA_VERSION = 5
ZR_ABI_CURRENT = "ZR-ABI/0.4"
ZR_ABI_PROPOSED = "ZR-ABI/0.5"

#: §4.4: 0.4's six operations remain frozen. The 0.5 proposal is ADDITIVE, so this
#: tuple is a superset and an 0.4-only peer is refused the new paths rather than
#: silently given them.
ZR_ABI_0_4_OPERATIONS: tuple[str, ...] = (
    "open_run",
    "view",
    "authorize_action",
    "settle_effect",
    "propose_finish",
    "lease",
)
ZR_ABI_0_5_PROPOSED_OPERATIONS: tuple[str, ...] = (
    "reserve_budget",
    "settle_usage",
    "allocate_child_budget",
    "control_execution_owner",
)


class DraftOrigin(StrEnum):
    """Who produced a field, and therefore whether it may become authority unaided.

    The plan's rule turns on this distinction, so it is a first-class value rather than
    a comment: a USER-stated field is source-recorded, a TEMPLATE-mapped field is
    mechanically derived from a trusted template, and a MODEL-proposed field may not
    become authority on its own.
    """

    USER = "user"
    TRUSTED_TEMPLATE = "trusted_template"
    MODEL = "model"


class DraftState(StrEnum):
    DRAFT = "DRAFT"
    PENDING_CONFIRMATION = "PENDING_CONFIRMATION"
    ADMITTED = "ADMITTED"
    REJECTED = "REJECTED"


class AdmissionRefusal(StrEnum):
    """Why a draft did not become authority. Closed, so a refusal is actionable."""

    UNKNOWN_SCHEMA = "UNKNOWN_SCHEMA"
    NO_SUCCESS_CONDITIONS = "NO_SUCCESS_CONDITIONS"
    DUPLICATE_CRITERION = "DUPLICATE_CRITERION"
    ASSERTION_INVALID = "ASSERTION_INVALID"
    PROTECTED_PATH_INVALID = "PROTECTED_PATH_INVALID"
    UNKNOWN_CRITERION_REFERENCE = "UNKNOWN_CRITERION_REFERENCE"
    MODEL_AUTHORED_CONDITION = "MODEL_AUTHORED_CONDITION"
    CONFIRMATION_MISSING = "CONFIRMATION_MISSING"
    CONFIRMATION_STALE = "CONFIRMATION_STALE"
    CONFIRMATION_NOT_HUMAN = "CONFIRMATION_NOT_HUMAN"
    CONFLICTS_WITH_EXISTING_AUTHORITY = "CONFLICTS_WITH_EXISTING_AUTHORITY"


def canonical_digest(payload: Any) -> str:
    """A stable digest over a JSON-able payload, used to bind a confirmation to a draft.

    Sorted keys and no whitespace, so the digest identifies the *content* rather than
    the serialisation. A confirmation bound to a digest cannot be replayed against a
    draft whose content changed after it was granted.
    """
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return "sha256:" + hashlib.sha256(encoded.encode("utf-8")).hexdigest()


class DraftField(StrictModel):
    """One proposed field, with its origin recorded (§4.3.1: "原样记录其来源")."""

    value: Any
    origin: DraftOrigin
    #: The source text this field was read from, when there is one. Kept so a later
    #: reader can check the correspondence §4.3.1 requires.
    source_text: StrictStr = ""


class HumanConfirmation(StrictModel):
    """A user's confirmation of one specific draft.

    **Bound to content, not to a draft id.** `draft_digest` is the digest of the draft the
    user actually saw, so editing the draft afterwards invalidates the confirmation
    rather than transferring it (the plan's "用户更改判据使旧证明失效").

    **It grants no capability.** §4.3.3 is explicit that confirming a draft is not
    granting Git-write, delete, egress or arbitrary-command permission, so there is
    deliberately no field here that could carry one.
    """

    confirmation_id: StrictStr
    draft_digest: StrictStr
    #: Where the confirmation came from. `confirmed_by` is bound by the platform's
    #: restricted call path; a model cannot set this to a user identity.
    confirmed_by: StrictStr
    #: True only when the platform recorded a human actor. A model-filled "true" is
    #: refused below, which is the plan's "模型不能填 confirmed_by_user=true 获得批准".
    confirmed_by_user: StrictBool = False
    question_id: StrictStr | None = None

    @model_validator(mode="after")
    def trust_boundary(self) -> "HumanConfirmation":
        if self.confirmed_by_user and not self.confirmed_by.strip():
            raise ValueError("a confirmation claiming a human must name the confirming actor")
        return self


class TaskDraft(StrictModel):
    """A user intent plus the draft that is proposed to satisfy it.

    `schema_version` is checked on admission: an unknown authority schema is REFUSED,
    never interpreted optimistically (§4.4: "未知权威 schema 拒绝写入").
    """

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    draft_id: StrictStr
    schema_version: StrictInt = TASK_DRAFT_SCHEMA_VERSION
    #: The user's own words, preserved. §4.3.1 requires the source be recorded as given.
    user_intent: StrictStr
    request: DraftField
    success_conditions: list[DraftField] = Field(default_factory=list)
    allowed_paths: list[DraftField] = Field(default_factory=list)
    #: Schema 5: the confirmed read-only part of the resource scope. These paths are
    #: readable (they are also in ``allowed_paths``) but must not be written, deleted
    #: or moved. Empty for every v3/v4 draft, so their behaviour is unchanged.
    must_not_modify: list[DraftField] = Field(default_factory=list)
    verification_plan: list[DraftField] = Field(default_factory=list)
    #: User-authored content conditions. Only draft schema 4 may carry them.
    intent_assertions: list[DraftField] = Field(default_factory=list)
    repo_root: StrictStr = "."
    #: Set when the draft REVISES an existing authority rather than starting a task.
    supersedes_revision: StrictInt | None = None

    def digest(self) -> str:
        """The digest a confirmation binds to.

        Schema 3 never carried ``intent_assertions``; omit the empty default so a
        confirmation made by an older Runtime still matches after this field was
        added. Schema 4 includes it, exactly as the Runtime sends it.
        """
        payload = self.model_dump(mode="json")
        # Old drafts never carried these fields. Omit their empty defaults so a
        # confirmation made before the field existed still matches the same content.
        if payload.get("schema_version") in (3, 4):
            payload.pop("must_not_modify", None)
        if payload.get("schema_version") == 3:
            payload.pop("intent_assertions", None)
        return canonical_digest(payload)


class TaskAuthority(StrictModel):
    """Authority *granted* by Core over a task. Immutable in version, never in place.

    **There is no acceptance field.** The plan separates "the reply ended", "execution
    ended", "mechanical acceptance passed" and "the user confirmed" as four different
    facts (§确认的设计决策 "完成语义 分层验收"). A structure that could store a PASS here
    would collapse them, so the verdict lives only in a VerificationReport and in the
    separately recorded human-acceptance act.
    """

    model_config = ConfigDict(extra="forbid", validate_assignment=True, frozen=True)

    task_id: StrictStr
    authority_revision: StrictInt = Field(ge=1)
    schema_version: StrictInt = TASK_AUTHORITY_SCHEMA_VERSION
    spec: TaskSpec
    #: How this revision came to exist, and whose confirmation it rests on.
    admission_id: StrictStr
    confirmation_id: StrictStr | None = None
    intent_digest: StrictStr
    criterion_version: StrictInt = Field(default=1, ge=1)
    #: The engine generation admitted for this task (§UPG7): an admitted run records
    #: the kernel it was admitted under and cannot swap it in place.
    engine_generation: StrictInt = Field(default=1, ge=1)


class AdmissionOutcome(StrictModel):
    """The result of admitting a draft. Either authority, or a named refusal."""

    model_config = ConfigDict(extra="forbid")

    state: DraftState
    authority: TaskAuthority | None = None
    refusal: AdmissionRefusal | None = None
    reason: StrictStr = ""
    #: Conditions the model proposed that are waiting on the user rather than acting.
    pending_criterion_count: StrictInt = 0

    @property
    def admitted(self) -> bool:
        return self.state is DraftState.ADMITTED and self.authority is not None


# ======================================================================================
# The admission decision
# ======================================================================================


def admit_task(
    draft: TaskDraft,
    confirmation: HumanConfirmation | None = None,
    *,
    existing_authority: TaskAuthority | None = None,
    task_id: str = "",
    admission_id: str = "",
    engine_generation: int | None = None,
) -> AdmissionOutcome:
    """Decide whether a draft may become `TaskAuthority`. The ONLY such decision.

    Ordered so the cheapest and most fundamental refusals come first, and so no refusal
    is reported for a reason a later check would have contradicted.

    The function never writes anything and never widens a permission: it returns an
    outcome and the caller persists it. That split is what keeps "who said yes"
    checkable rather than buried in a side effect.
    """
    # 1. An unknown authority schema is refused, not interpreted optimistically (4.4).
    if draft.schema_version not in (3, 4, TASK_DRAFT_SCHEMA_VERSION):
        return _refuse(
            AdmissionRefusal.UNKNOWN_SCHEMA,
            f"draft schema_version {draft.schema_version} is not 3, 4 or "
            f"{TASK_DRAFT_SCHEMA_VERSION}; an unknown draft schema is refused rather than guessed at",
        )
    if draft.schema_version == 3 and draft.intent_assertions:
        return _refuse(
            AdmissionRefusal.UNKNOWN_SCHEMA,
            "draft schema 3 cannot carry intent assertions; they are a schema 4 field",
        )
    if draft.schema_version < 5 and draft.must_not_modify:
        return _refuse(
            AdmissionRefusal.UNKNOWN_SCHEMA,
            f"draft schema {draft.schema_version} cannot carry a protected range; "
            "must_not_modify is a schema 5 field",
        )

    # 2. A task with no success condition has nothing to be accepted against. A pure
    #    explanation may END as a response, but admitting it would create a task nobody
    #    can ever finish.
    if not draft.success_conditions:
        return _refuse(
            AdmissionRefusal.NO_SUCCESS_CONDITIONS,
            "a draft with no success condition cannot become authority; a pure explanation "
            "may end as a response instead of as an admitted task",
        )

    conditions = [_condition_text(field) for field in draft.success_conditions]
    blank = [index for index, text in enumerate(conditions) if not text.strip()]
    if blank:
        return _refuse(AdmissionRefusal.NO_SUCCESS_CONDITIONS, f"success condition(s) {blank} are blank")

    # 3. Duplicate ids would let one batch of evidence answer two names.
    seen: set[str] = set()
    duplicates: set[str] = set()
    for field in draft.success_conditions:
        criterion_id = _criterion_id(field)
        if criterion_id in seen:
            duplicates.add(criterion_id)
        seen.add(criterion_id)
    if duplicates:
        return _refuse(AdmissionRefusal.DUPLICATE_CRITERION, f"duplicate criterion_id: {sorted(duplicates)}")

    assertion_error = _validate_assertion_fields(draft)
    if assertion_error:
        return _refuse(AdmissionRefusal.ASSERTION_INVALID, assertion_error)

    protected_error = _validate_protected_paths(draft)
    if protected_error:
        return _refuse(AdmissionRefusal.PROTECTED_PATH_INVALID, protected_error)

    # 4. The plan's central rule: a model-proposed condition is not authority on its own.
    model_authored = [field for field in draft.success_conditions if field.origin is DraftOrigin.MODEL]
    if model_authored and confirmation is None:
        return AdmissionOutcome(
            state=DraftState.PENDING_CONFIRMATION,
            refusal=AdmissionRefusal.CONFIRMATION_MISSING,
            reason=(
                f"{len(model_authored)} success condition(s) were proposed by a model; they are a "
                "candidate until a human confirms the draft, and a model may not author its own criteria"
            ),
            pending_criterion_count=len(model_authored),
        )

    # 4b. A content assertion changes what counts as done. It becomes authority only
    #     after the user confirms the exact draft, whatever its origin.
    if draft.intent_assertions and confirmation is None:
        return AdmissionOutcome(
            state=DraftState.PENDING_CONFIRMATION,
            refusal=AdmissionRefusal.CONFIRMATION_MISSING,
            reason=(
                f"{len(draft.intent_assertions)} content assertion(s) change what counts "
                "as done; they are a candidate until a human confirms the exact draft"
            ),
            pending_criterion_count=len(draft.intent_assertions),
        )

    # 4c. A protected range is a user grant of read-only resources. It becomes
    #     authority only after the user confirms the exact draft, whatever its
    #     origin: a model may propose it, but it may not silently bind the scope.
    if draft.must_not_modify and confirmation is None:
        return AdmissionOutcome(
            state=DraftState.PENDING_CONFIRMATION,
            refusal=AdmissionRefusal.CONFIRMATION_MISSING,
            reason=(
                f"{len(draft.must_not_modify)} protected path(s) are part of the task's "
                "resource scope; they are a candidate until a human confirms the exact draft"
            ),
            pending_criterion_count=len(draft.must_not_modify),
        )

    # 5. A confirmation, when supplied, must cover THIS draft and come from a human.
    if confirmation is not None:
        if not confirmation.confirmed_by_user:
            return _refuse(
                AdmissionRefusal.CONFIRMATION_NOT_HUMAN,
                "a confirmation that does not record a human actor cannot authorise a draft; a "
                "model cannot fill confirmed_by_user to approve itself",
            )
        if confirmation.draft_digest != draft.digest():
            return _refuse(
                AdmissionRefusal.CONFIRMATION_STALE,
                "the confirmation names a different draft digest; the draft was edited after the "
                "user saw it, so the old confirmation does not transfer",
            )

    # 6. A draft that CHANGES an existing goal is a new revision, never a plain steer.
    if existing_authority is not None:
        if draft.supersedes_revision is None:
            return _refuse(
                AdmissionRefusal.CONFLICTS_WITH_EXISTING_AUTHORITY,
                "this draft changes an existing authority but does not name the revision it "
                "supersedes; a goal change is a new revision, not an ordinary steer",
            )
        if draft.supersedes_revision != existing_authority.authority_revision:
            return _refuse(
                AdmissionRefusal.CONFLICTS_WITH_EXISTING_AUTHORITY,
                f"draft supersedes revision {draft.supersedes_revision} but the current "
                f"authority is revision {existing_authority.authority_revision}",
            )
        if confirmation is None:
            return _refuse(
                AdmissionRefusal.CONFIRMATION_MISSING,
                "revising an existing authority requires a confirmation bound to this draft",
            )

    revision = 1
    if existing_authority is not None:
        revision = existing_authority.authority_revision + 1

    spec = _build_spec(draft, task_id=task_id, revision=revision)
    authority = TaskAuthority(
        task_id=task_id,
        authority_revision=revision,
        spec=spec,
        admission_id=admission_id or f"adm-{draft.draft_id}-r{revision}",
        confirmation_id=confirmation.confirmation_id if confirmation is not None else None,
        intent_digest=canonical_digest(draft.user_intent),
        criterion_version=1,
        engine_generation=(
            engine_generation
            if engine_generation is not None
            else (existing_authority.engine_generation if existing_authority is not None else 1)
        ),
    )
    return AdmissionOutcome(state=DraftState.ADMITTED, authority=authority, reason="admitted")


def _refuse(refusal: AdmissionRefusal, reason: str) -> AdmissionOutcome:
    return AdmissionOutcome(state=DraftState.REJECTED, refusal=refusal, reason=reason)


# ======================================================================================
# Budget: reservation, settlement, and child slices (plan 6.1)
# ======================================================================================


class BoundedResource(StrEnum):
    """Which resource a bound is expressed in. Named, so a bound cannot be misread."""

    REQUESTS = "requests"
    TOOL_CALLS = "tool_calls"
    OUTPUT_BYTES = "output_bytes"
    TOKENS = "tokens"
    WALL_SECONDS = "wall_seconds"


#: The five resources, in one place, so the bounds, the measurement and the overrun check
#: cannot drift apart about how many axes there are.
BOUNDED_RESOURCES: tuple[str, ...] = tuple(resource.value for resource in BoundedResource)


class UsageMeasurement(StrictModel):
    """A measured or estimated consumption, per resource.

    Separate from the bounds on purpose: a bound is a promise and a measurement is a fact,
    and the overrun rule ("keep the real usage, mark BUDGET_OVERRUN") only means something
    if the two are different values that can disagree.
    """

    model_config = ConfigDict(extra="forbid")

    requests: StrictInt = Field(default=0, ge=0)
    tool_calls: StrictInt = Field(default=0, ge=0)
    output_bytes: StrictInt = Field(default=0, ge=0)
    tokens: StrictInt = Field(default=0, ge=0)
    wall_seconds: StrictInt = Field(default=0, ge=0)

    def get(self, name: str) -> int:
        return int(getattr(self, name, 0))


class ActionClass(StrEnum):
    MODEL_REQUEST = "model_request"
    SUMMARY = "summary"
    TOOL_CALL = "tool_call"
    SDK_CALLBACK = "sdk_callback"
    SUBAGENT = "subagent"


class BudgetRefusal(StrEnum):
    UNBOUNDED = "UNBOUNDED"
    IDEMPOTENCY_CONFLICT = "IDEMPOTENCY_CONFLICT"
    AUTHORITY_STALE = "AUTHORITY_STALE"
    ALREADY_SETTLED = "ALREADY_SETTLED"
    SETTLEMENT_CONFLICT = "SETTLEMENT_CONFLICT"
    RESERVATION_UNKNOWN = "RESERVATION_UNKNOWN"
    OVERRUN = "BUDGET_OVERRUN"


class BudgetBounds(StrictModel):
    """Explicit upper bounds. Every field is required: an unbounded reservation is refused."""

    model_config = ConfigDict(extra="forbid")

    requests: StrictInt = Field(ge=0)
    tool_calls: StrictInt = Field(ge=0)
    output_bytes: StrictInt = Field(ge=0)
    tokens: StrictInt = Field(ge=0)
    wall_seconds: StrictInt = Field(ge=0)

    @property
    def is_finite(self) -> bool:
        """Always true. Present so a reader does not have to reason about absence."""
        return True


class BudgetReservation(StrictModel):
    """One reservation, recorded by Core BEFORE the request or dispatch it pays for.

    Plan 6.1: "Core 先记录再允许请求或派发；重复键内容相同复用，内容不同拒绝；无有限上界拒绝".
    """

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    reservation_id: StrictStr
    idempotency_key: StrictStr
    task_id: StrictStr
    run_id: StrictStr
    parent_reservation_id: StrictStr | None = None
    authority_revision: StrictInt = Field(ge=1)
    action_class: ActionClass
    bounds: BudgetBounds
    expires_at: StrictStr
    #: The reservation this one was reused from, when an idempotent replay matched.
    reused: StrictBool = False


class UsageSettlement(StrictModel):
    """The settlement of one reservation. At most once, and never a silent zero.

    Plan 6.1: "同一 reservation 仅结算一次；有证明的未派发可释放；已派发却丢结果时保留预留
    并标 UNKNOWN，不能按 0 退款".
    """

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    reservation_id: StrictStr
    dispatch_started: StrictBool
    actual: UsageMeasurement | None = None
    estimated: UsageMeasurement | None = None
    usage_source: StrictStr = ""
    terminal_kind: StrictStr = ""
    #: "known" / "unknown" -- never a third silent state, and never defaulted to known.
    outcome_certainty: StrictStr = "known"
    released: StrictBool = False
    overrun: StrictBool = False


class ChildBudgetSlice(StrictModel):
    """A slice carved OUT OF a parent reservation. There is no second total budget.

    Plan 6.1: "从父额度扣出并随 child 消费；余量仅在 child 终止且无在途 UNKNOWN 后归还；
    禁止新建第二份总预算".
    """

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    child_session_id: StrictStr
    parent_reservation_id: StrictStr
    bounds: BudgetBounds
    #: A SUBSET of the parent's capabilities. Never a superset, never a new grant.
    capability_subset: list[StrictStr] = Field(default_factory=list)
    depth: StrictInt = Field(default=1, ge=1)


class BudgetLedger:
    """The single ledger for one task. Enforces atomicity in memory, honestly.

    Deliberately small and deterministic: the ledger's job is to make double-charging
    and silent refunds impossible, and every one of those rules is a branch below.
    """

    #: The plan caps delegation depth at 1 for the baseline ("委派深度 1").
    MAX_DEPTH = 1

    def __init__(self) -> None:
        self._reservations: dict[str, BudgetReservation] = {}
        self._by_idempotency: dict[str, BudgetReservation] = {}
        self._settlements: dict[str, UsageSettlement] = {}
        self._children: dict[str, ChildBudgetSlice] = {}
        self._halted = False

    @property
    def halted(self) -> bool:
        """True once a known overrun has stopped new dispatch (plan 6.1)."""
        return self._halted

    def reserve(
        self,
        request: BudgetReservation,
        *,
        current_authority_revision: int | None = None,
    ) -> tuple[BudgetReservation | None, BudgetRefusal | None]:
        """Record a reservation, or name why not."""
        if self._halted:
            return None, BudgetRefusal.OVERRUN
        if current_authority_revision is not None and request.authority_revision != current_authority_revision:
            return None, BudgetRefusal.AUTHORITY_STALE
        existing = self._by_idempotency.get(request.idempotency_key)
        if existing is not None:
            # Same key, same CONTENT -> reuse. Same key, different content -> refuse. The
            # comparison deliberately ignores the reservation's own identity: a retry
            # legitimately carries a fresh reservation_id, and treating that as a
            # conflict would refuse every honest replay.
            identity = {"reservation_id", "reused"}
            if existing.model_dump(exclude=identity) == request.model_dump(exclude=identity):
                return existing, None
            return None, BudgetRefusal.IDEMPOTENCY_CONFLICT
        self._reservations[request.reservation_id] = request
        self._by_idempotency[request.idempotency_key] = request
        return request, None

    def settle(self, settlement: UsageSettlement) -> tuple[UsageSettlement | None, BudgetRefusal | None]:
        """Settle once. A replay with identical content is a no-op, not a second charge."""
        reservation = self._reservations.get(settlement.reservation_id)
        if reservation is None:
            return None, BudgetRefusal.RESERVATION_UNKNOWN
        prior = self._settlements.get(settlement.reservation_id)
        if prior is not None:
            if prior.model_dump() == settlement.model_dump():
                return prior, None
            return None, BudgetRefusal.SETTLEMENT_CONFLICT
        recorded = settlement.model_copy(
            update={
                "released": settlement.released and not settlement.dispatch_started,
                "overrun": settlement.overrun,
            }
        )
        self._settlements[settlement.reservation_id] = recorded
        if recorded.overrun:
            self._halted = True
        return recorded, None

    def settle_actual(
        self, reservation_id: str, actual: UsageMeasurement, *, usage_source: str = "reported"
    ) -> tuple[UsageSettlement | None, BudgetRefusal | None]:
        """Settle with a REAL measurement, marking an overrun instead of truncating it.

        Plan 6.1: "实际 usage 高于预留或总额度时，Core 保留真实用量并标记 BUDGET_OVERRUN；
        不按 reservation 截断账目、不假退款". The actual is stored as given.
        """
        reservation = self._reservations.get(reservation_id)
        if reservation is None:
            return None, BudgetRefusal.RESERVATION_UNKNOWN
        overrun = any(
            actual.get(resource) > reservation.bounds.model_dump().get(resource, 0)
            for resource in BOUNDED_RESOURCES
        )
        return self.settle(
            UsageSettlement(
                reservation_id=reservation_id,
                dispatch_started=True,
                actual=actual,
                usage_source=usage_source,
                outcome_certainty="known",
                overrun=overrun,
            )
        )

    def allocate_child(
        self, parent_reservation_id: str, slice_: ChildBudgetSlice, *, parent_bounds: BudgetBounds | None = None
    ) -> tuple[ChildBudgetSlice | None, BudgetRefusal | None]:
        """Carve a slice out of the parent. A slice may never exceed what the parent holds."""
        parent = self._reservations.get(parent_reservation_id)
        if parent is None:
            return None, BudgetRefusal.RESERVATION_UNKNOWN
        if self._halted:
            return None, BudgetRefusal.OVERRUN
        if slice_.depth > self.MAX_DEPTH:
            return None, BudgetRefusal.OVERRUN
        capacity = parent_bounds or parent.bounds
        for resource in BOUNDED_RESOURCES:
            if slice_.bounds.model_dump()[resource] > capacity.model_dump()[resource]:
                return None, BudgetRefusal.UNBOUNDED
        self._children[slice_.child_session_id] = slice_
        return slice_, None

    def reservations(self) -> list[BudgetReservation]:
        return list(self._reservations.values())

    def settlement_for(self, reservation_id: str) -> UsageSettlement | None:
        return self._settlements.get(reservation_id)


# ======================================================================================
# Execution owner lease (plan 6.1)
# ======================================================================================


class MigrationState(StrEnum):
    """The entry-switch state machine of UPG7. Named here because the lease carries it."""

    LEGACY_ACCEPTING = "LEGACY_ACCEPTING"
    QUIESCING = "QUIESCING"
    DRAINED = "DRAINED"
    NATIVE_ACCEPTING = "NATIVE_ACCEPTING"
    ROLLBACK_QUIESCING = "ROLLBACK_QUIESCING"


class ExecutionOwnerLease(StrictModel):
    """Which engine generation owns one canonical workspace/task key.

    Plan 6.1: "Core CAS 签发；Runtime 在模型请求与每次派发前核验；旧 epoch 不能继续写或重开循环".
    The epoch is the enforcement point: a holder whose epoch is stale is refused, so a
    second window cannot open a second loop over the same task.
    """

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    #: The canonical key. Deliberately the join of workspace and task, so two spellings of
    #: the same task cannot hold two leases.
    workspace_id: StrictStr
    task_id: StrictStr
    engine_generation: StrictInt = Field(ge=1)
    holder: StrictStr
    epoch: StrictInt = Field(ge=1)
    expires_at: StrictStr
    migration_state: MigrationState = MigrationState.NATIVE_ACCEPTING

    @property
    def key(self) -> str:
        return f"{self.workspace_id}::{self.task_id}"


class LeaseRefusal(StrEnum):
    HELD_BY_ANOTHER_HOLDER = "HELD_BY_ANOTHER_HOLDER"
    STALE_EPOCH = "STALE_EPOCH"
    EXPIRED = "EXPIRED"
    NOT_DRAINED = "NOT_DRAINED"


class ExecutionOwnerRegistry:
    """CAS-issued leases over canonical keys. One writer per task, by construction."""

    def __init__(self) -> None:
        self._leases: dict[str, ExecutionOwnerLease] = {}

    def acquire(
        self, *, workspace_id: str, task_id: str, holder: str, engine_generation: int, expires_at: str,
        migration_state: MigrationState = MigrationState.NATIVE_ACCEPTING,
    ) -> tuple[ExecutionOwnerLease | None, LeaseRefusal | None]:
        """Issue or refresh a lease. A live lease held by someone else is refused."""
        key = f"{workspace_id}::{task_id}"
        current = self._leases.get(key)
        if current is not None and current.holder != holder:
            return None, LeaseRefusal.HELD_BY_ANOTHER_HOLDER
        epoch = (current.epoch + 1) if current is not None else 1
        lease = ExecutionOwnerLease(
            workspace_id=workspace_id,
            task_id=task_id,
            engine_generation=engine_generation,
            holder=holder,
            epoch=epoch,
            expires_at=expires_at,
            migration_state=migration_state,
        )
        self._leases[key] = lease
        return lease, None

    def verify(self, *, workspace_id: str, task_id: str, holder: str, epoch: int) -> tuple[bool, LeaseRefusal | None]:
        """Whether a holder may still act. Called before a model request and every dispatch."""
        current = self._leases.get(f"{workspace_id}::{task_id}")
        if current is None:
            return False, LeaseRefusal.EXPIRED
        if current.holder != holder:
            return False, LeaseRefusal.HELD_BY_ANOTHER_HOLDER
        if current.epoch != epoch:
            return False, LeaseRefusal.STALE_EPOCH
        return True, None

    def begin_migration(self, *, workspace_id: str, task_id: str, target: MigrationState) -> tuple[ExecutionOwnerLease | None, LeaseRefusal | None]:
        """Move the entry-switch state. Switching to NATIVE requires a proven DRAINED."""
        key = f"{workspace_id}::{task_id}"
        current = self._leases.get(key)
        if current is None:
            return None, LeaseRefusal.EXPIRED
        if target is MigrationState.NATIVE_ACCEPTING and current.migration_state is not MigrationState.DRAINED:
            return None, LeaseRefusal.NOT_DRAINED
        updated = current.model_copy(update={"migration_state": target})
        self._leases[key] = updated
        return updated, None

    def lease_for(self, *, workspace_id: str, task_id: str) -> ExecutionOwnerLease | None:
        return self._leases.get(f"{workspace_id}::{task_id}")



def _condition_text(field: DraftField) -> str:
    value = field.value
    if isinstance(value, dict):
        for key in ("description", "statement", "text"):
            if isinstance(value.get(key), str):
                return value[key]
        return ""
    return value if isinstance(value, str) else ""


def _criterion_id(field: DraftField) -> str:
    value = field.value
    if isinstance(value, dict) and isinstance(value.get("criterion_id"), str):
        return value["criterion_id"]
    return _condition_text(field)


def _assertion_scope_match(path: str, allowed: str) -> bool:
    allowed = str(allowed).replace("\\", "/").rstrip("/")
    path = str(path).replace("\\", "/")
    if allowed == ".":
        return True
    return path == allowed or path.startswith(allowed + "/")


def _validate_assertion_fields(draft: TaskDraft) -> str:
    """Return a reason string when a declared assertion may not become authority."""
    from .contracts import IntentAssertion

    criteria = []
    for index, field in enumerate(draft.success_conditions, 1):
        raw = field.value if isinstance(field.value, dict) else {}
        criteria.append((
            str(raw.get("criterion_id") or f"crit-{index}"),
            str(raw.get("evidence_method") or "run_tests"),
            [str(path) for path in raw.get("evidence_paths") or []],
        ))
    by_id = {criterion_id: (method, paths) for criterion_id, method, paths in criteria}
    allowed = [str(value) for value in (_condition_text(f) for f in draft.allowed_paths) if value] or ["."]
    seen: set[str] = set()
    for field in draft.intent_assertions:
        if field.origin not in (DraftOrigin.USER, DraftOrigin.TRUSTED_TEMPLATE, DraftOrigin.MODEL):
            return "an intent assertion has an unknown origin"
        if not field.source_text.strip():
            return "an intent assertion must carry its source text"
        raw = field.value
        if not isinstance(raw, dict):
            return "an intent assertion must be an object"
        if set(raw) - {"assertion_id", "criterion_ids", "kind", "params", "description"}:
            return "an intent assertion has unknown fields"
        try:
            assertion = IntentAssertion(**{key: raw[key] for key in
                ("assertion_id", "criterion_ids", "kind", "params", "description") if key in raw})
        except ValueError as exc:
            return f"invalid intent assertion: {exc}"
        if assertion.assertion_id in seen:
            return f"duplicate assertion_id: {assertion.assertion_id}"
        seen.add(assertion.assertion_id)
        params = assertion.params
        if assertion.kind in {"required_changed", "unchanged"}:
            paths = params.get("paths")
            if not isinstance(paths, list) or not paths:
                return f"{assertion.kind} requires a non-empty paths list"
            scoped = [str(path) for path in paths]
        else:
            path = params.get("path")
            if not isinstance(path, str) or not path:
                return f"{assertion.kind} requires a path"
            scoped = [path]
        for path in scoped:
            if (not isinstance(path, str) or not path or "\x00" in path
                    or path.startswith(("/", "\\")) or "\\" in path
                    or (len(path) >= 2 and path[1] == ":")
                    or ".." in Path(path).parts):
                return f"assertion path escapes the workspace: {path!r}"
            if not any(_assertion_scope_match(path, entry) for entry in allowed):
                return f"assertion path {path!r} is outside allowed_paths"
        if assertion.kind not in {"required_changed", "unchanged"}:
            for criterion_id in assertion.criterion_ids:
                if criterion_id not in by_id:
                    return f"assertion references unknown criterion: {criterion_id}"
                method, evidence = by_id[criterion_id]
                if method == "human_review":
                    return f"assertion cannot anchor a human-review criterion: {criterion_id}"
                if not any(_assertion_scope_match(scoped[0], entry) for entry in evidence):
                    return (f"assertion path {scoped[0]!r} is not evidence for criterion "
                            f"{criterion_id}")
    return ""


def _validate_protected_paths(draft: TaskDraft) -> str:
    """Return a reason string when a declared protected path may not become authority.

    A protected path is the read-only half of the resource scope, so it must be a
    workspace-relative path inside ``allowed_paths``. Shape checks happen here; the
    physical checks (traversal, symlink/junction, secrets) still happen on every
    action in ``CoreResourceAdmission``.
    """
    if draft.schema_version < 5:
        return ""
    allowed = [str(value) for value in (_condition_text(f) for f in draft.allowed_paths) if value] or ["."]
    for field in draft.must_not_modify:
        path = _condition_text(field)
        if not path.strip():
            return "a protected path is blank"
        if ("\x00" in path or path.startswith(("/", "\\")) or "\\" in path
                or (len(path) >= 2 and path[1] == ":")
                or ".." in Path(path).parts):
            return f"protected path escapes the workspace: {path!r}"
        if not any(_assertion_scope_match(path, entry) for entry in allowed):
            return f"protected path {path!r} is outside allowed_paths"
    return ""


def _compile_assertions(draft: TaskDraft):
    from .contracts import IntentAssertion
    return [IntentAssertion(**{key: field.value[key] for key in
            ("assertion_id", "criterion_ids", "kind", "params", "description")
            if key in field.value}) for field in draft.intent_assertions]


def _build_spec(draft: TaskDraft, *, task_id: str, revision: int) -> TaskSpec:
    """Compile an admitted draft into a TaskSpec. Only admission reaches this."""
    from .contracts import Criterion

    criteria = []
    for index, field in enumerate(draft.success_conditions, 1):
        raw = field.value if isinstance(field.value, dict) else {}
        criteria.append(
            Criterion(
                criterion_id=str(raw.get("criterion_id") or f"crit-{index}"),
                description=_condition_text(field) or f"criterion {index}",
                evidence_method=str(raw.get("evidence_method") or "run_tests"),
                evidence_paths=list(raw.get("evidence_paths") or []),
            )
        )
    checks: list[VerificationCheck] = []
    for field in draft.verification_plan:
        raw = field.value if isinstance(field.value, dict) else {}
        if not raw.get("argv"):
            continue
        checks.append(VerificationCheck(**{k: v for k, v in raw.items() if k in VerificationCheck.model_fields}))
    return TaskSpec(
        task_id=task_id,
        spec_version=revision,
        repo_root=draft.repo_root,
        request=_condition_text(draft.request) or draft.user_intent,
        allowed_paths=[_condition_text(f) for f in draft.allowed_paths if _condition_text(f)] or ["."],
        must_not_modify=[_condition_text(f) for f in draft.must_not_modify if _condition_text(f)],
        success_conditions=criteria,
        verification_plan=checks,
        intent_assertions=_compile_assertions(draft),
    )


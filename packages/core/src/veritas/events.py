"""Typed Event v1 contract (WP-03a).

Why a second event vocabulary
-----------------------------
``store.py`` already appends events, but ``event_type`` is a free string: nine wire
values (``RUN_CREATED``, ``STATE``, ``INVOCATION_STARTING``, ``OBSERVATION``,
``PROVIDER_RESPONSE``, ``PROVIDER_ERROR``, ``REQUEST_HEADER``, ``VERIFICATION``,
``VERIFICATION_ROUTING``) with ``payload_json`` as an unvalidated dict. That is enough
to replay a run and not enough to *reason* about one: nothing says which fields a
``TOOL_SETTLED`` must carry, so a reader discovers the shape by inspecting artifacts,
and a writer can omit a field nobody notices until recovery needs it.

This module is the contract for the typed vocabulary in the upgrade plan's §4.5. It is
pure schema -- no IO, no store, no runner. WP-03b persists it; WP-04b emits it.

Correlation
-----------
Every event carries a ``correlation_id``: the one identifier that ties a causal chain
together (admission -> run -> model request -> tool intent -> execution -> settlement ->
terminal). ``run_id`` says which run an event belongs to; ``correlation_id`` says which
*chain of decisions* it belongs to, which is the question recovery and the crash matrix
actually ask.

Append-only, expressed structurally
-----------------------------------
Events are frozen models. An event that can be edited in place is not a log, it is a
mutable variable with extra steps, and every guarantee about "what was known at the
time" becomes unverifiable. ``schema_version`` is per event rather than global for the
same reason: an old event keeps the version it was written under, so a mixed on-disk
history stays readable instead of being reinterpreted by whatever code is running now.

Relationship to the nine legacy wire types
------------------------------------------
``LEGACY_EVENT_TYPES`` lists them. They are not renamed or replaced here: WP-03b adds
the typed path alongside, and the mapping is documented rather than assumed, so nobody
later "tidies up" a frozen vocabulary that experiment artifacts still reference.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Mapping

from pydantic import (
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    ValidationError,
    model_serializer,
    model_validator,
)

from .contracts import FileChangeKind, SideEffectOutcome, StrictModel

EVENT_SCHEMA_VERSION = "v1"

# The nine free-string types store.py already writes. Frozen: experiment artifacts
# reference them by name, so this module records the relationship instead of renaming.
LEGACY_EVENT_TYPES = (
    "RUN_CREATED",
    "STATE",
    "INVOCATION_STARTING",
    "OBSERVATION",
    "PROVIDER_RESPONSE",
    "PROVIDER_ERROR",
    "REQUEST_HEADER",
    "VERIFICATION",
    "VERIFICATION_ROUTING",
)


class EventKind(str, Enum):
    """The typed vocabulary. Order follows the plan's section 4.5 list."""

    TASK_CREATED = "TASK_CREATED"
    MESSAGE_ADMITTED = "MESSAGE_ADMITTED"
    RUN_LEASE_ACQUIRED = "RUN_LEASE_ACQUIRED"
    RUN_LEASE_RELEASED = "RUN_LEASE_RELEASED"
    RUN_LEASE_LOST = "RUN_LEASE_LOST"
    MODEL_REQUEST_STARTED = "MODEL_REQUEST_STARTED"
    MODEL_RESPONSE_ASSEMBLED = "MODEL_RESPONSE_ASSEMBLED"
    DECISION_VALIDATED = "DECISION_VALIDATED"
    TOOL_INTENT_RECORDED = "TOOL_INTENT_RECORDED"
    AUTHORIZATION_DECIDED = "AUTHORIZATION_DECIDED"
    APPROVAL_REQUESTED = "APPROVAL_REQUESTED"
    APPROVAL_RESOLVED = "APPROVAL_RESOLVED"
    TOOL_EXECUTION_STARTED = "TOOL_EXECUTION_STARTED"
    TOOL_SETTLED = "TOOL_SETTLED"
    QUESTION_RAISED = "QUESTION_RAISED"
    ANSWER_ADMITTED = "ANSWER_ADMITTED"
    CHECKPOINT_SAVED = "CHECKPOINT_SAVED"
    VERIFICATION_STARTED = "VERIFICATION_STARTED"
    VERIFICATION_FINISHED = "VERIFICATION_FINISHED"
    RUN_TERMINAL = "RUN_TERMINAL"
    EXPERIENCE_RECORDED = "EXPERIENCE_RECORDED"
    # Not from the plan's §4.5 list: ADR-0040 adds the two kinds that make "who decided
    # what counts as done" part of the same append-only record as everything else. The
    # first is non-authoritative (a request), the second is the only authority-bearing
    # kind in the vocabulary. A 22nd and 23rd kind were explicitly ruled in, so the
    # closed-set guards that go red on this edit are the intended cost, not an accident.
    CRITERION_PROPOSED = "CRITERION_PROPOSED"
    CRITERION_ACCEPTED = "CRITERION_ACCEPTED"
    # UPG9.2 (Round 2): repetition verdicts. TRIGGERED is the durable record
    # that an about-to-execute call would be the threshold-th consecutive
    # identical admitted call and was denied with DOOM_LOOP_ASK_REQUIRED;
    # ADVISORY is the non-blocking text-repetition observation. Neither is
    # authority: neither settles, retries nor grades anything -- they make
    # repetition measurable and interruptible.
    DOOM_LOOP_TRIGGERED = "DOOM_LOOP_TRIGGERED"
    DOOM_LOOP_ADVISORY = "DOOM_LOOP_ADVISORY"


class EventPayload(StrictModel):
    """Base for every payload. Unknown fields are refused, not ignored.

    ``extra="forbid"`` is the whole point of the module: a payload that grows a field
    no reader knows about is how a schema stops describing reality while still
    validating.
    """

    model_config = ConfigDict(extra="forbid")


# --- payloads, one per kind ---------------------------------------------------


class TaskCreatedPayload(EventPayload):
    task_id: StrictStr
    task_class: StrictStr
    spec_digest: StrictStr


class MessageAdmittedPayload(EventPayload):
    message_id: StrictStr
    admission_key: StrictStr
    idempotent_replay: StrictBool = False


class RunLeaseAcquiredPayload(EventPayload):
    lease_id: StrictStr
    owner: StrictStr
    expires_at: StrictStr


class RunLeaseReleasedPayload(EventPayload):
    lease_id: StrictStr
    owner: StrictStr
    reason: StrictStr


class RunLeaseLostPayload(EventPayload):
    lease_id: StrictStr
    owner: StrictStr
    last_heartbeat_at: StrictStr
    detected_by: StrictStr


class ModelRequestStartedPayload(EventPayload):
    request_index: StrictInt
    prompt_digest: StrictStr


class ModelResponseAssembledPayload(EventPayload):
    request_index: StrictInt
    decision_kind: StrictStr
    response_digest: StrictStr


class DecisionValidatedPayload(EventPayload):
    decision_kind: StrictStr
    normalized: StrictBool
    warnings: list[StrictStr] = []


class ToolIntentRecordedPayload(EventPayload):
    invocation_id: StrictStr
    tool: StrictStr
    args_digest: StrictStr
    effect_class: StrictStr


class DoomLoopTriggeredPayload(EventPayload):
    """UPG9.2: the Nth consecutive identical admitted call was stopped.

    ``consecutive_count`` is the count INCLUDING the denied call (the one the
    model just proposed); ``threshold`` is the configured ask threshold. The
    identity travels as the persisted args digest only -- raw arguments stay
    unpersisted, per ARGS_DIGEST_CONFIDENTIALITY.
    """

    invocation_id: StrictStr
    tool: StrictStr
    args_digest: StrictStr
    consecutive_count: StrictInt
    threshold: StrictInt


class DoomLoopAdvisoryPayload(EventPayload):
    """UPG9.2: near-identical assistant text detected; recorded, not acted on.

    ``summary`` is a stable shape summary (gram size, similarity, turns back,
    digest) -- never the text itself, so the event stays loggable.
    """

    summary: StrictStr


class AuthorizationDecidedPayload(EventPayload):
    invocation_id: StrictStr
    tool: StrictStr
    decision: StrictStr
    reason: StrictStr


class ApprovalRequestedPayload(EventPayload):
    approval_id: StrictStr
    invocation_id: StrictStr
    tool: StrictStr


class ApprovalResolvedPayload(EventPayload):
    approval_id: StrictStr
    resolution: StrictStr
    resolved_by: StrictStr
    # PW-1.7 option B: present only when the operator granted a bounded
    # repeat count at approve() time (or a bounded binding was exhausted).
    # Absent on every other resolution -- the frozen payloads are unchanged.
    allowed_repeats: int | None = None


class ToolExecutionStartedPayload(EventPayload):
    invocation_id: StrictStr
    tool: StrictStr
    effect_class: StrictStr
    started_at: StrictStr


class ToolFileChange(EventPayload):
    """One file a tool actually wrote, in the terms a reader can check.

    ``path`` is workspace-relative and required: a file change with no locator is
    not a record of anything. ``name`` is the basename the compact row shows, and
    is carried separately so the UI does not have to re-derive it (and cannot get
    it wrong on Windows separators).

    ``write_result`` reuses :class:`SideEffectOutcome` rather than inventing a
    second success/failure vocabulary. It is the *invocation's* landed-state
    narrowed to this file, and it comes from the runtime's own settlement -- never
    from the fact that an edit was requested (design plan §4.3.2: "不因发起编辑便
    显示'已更新'").
    """

    path: StrictStr
    name: StrictStr | None = None
    change_kind: FileChangeKind | None = None
    write_result: SideEffectOutcome | None = None
    new_path: StrictStr | None = None


class ToolBatchAttribution(EventPayload):
    """Which aggregation bucket a settled operation belongs to.

    Design plan §4.3.2 groups adjacent operations only when they share a task, a
    phase *and* a purpose. The event carries the three keys and the UI groups;
    nothing here decides the grouping.

    Every key is optional because every key needs a real source. ``purpose`` has
    no Core source today (``ExecutionPlan`` carries no purpose field), so it stays
    ``None`` -- an invented purpose would be the fabricated attribution the design
    plan forbids, and §4.3.3 already prescribes the neutral fallback wording for
    a missing purpose.
    """

    task_id: StrictStr | None = None
    phase: StrictStr | None = None
    purpose: StrictStr | None = None


# The additive WP-41 field set. Kept as one tuple because three places must agree
# on it: the payload model, the serializer that preserves byte compatibility, and
# the OTel mapping table.
TOOL_SETTLED_DETAIL_FIELDS = (
    "command_text",
    "command_text_redacted",
    "command_cwd",
    "command_started_at",
    "exit_code",
    "duration_ms",
    "stdout_lines",
    "stderr_lines",
    "output_preview",
    "output_preview_truncated",
    "file_changes",
    "batch",
)

# Output preview ceilings. The line ceiling is the design plan's own number
# (§4.3.2: "默认显示最多 8 行"); the character ceiling is a payload safety rail
# on top of it, because eight lines of a minified file is still megabytes. Both
# are enforced by the producer, and the truncation they cause is reported in
# `output_preview_truncated` rather than left for a reader to infer.
OUTPUT_PREVIEW_MAX_LINES = 8
OUTPUT_PREVIEW_MAX_CHARS = 1_200


class ToolSettledPayload(EventPayload):
    """How one tool invocation ended.

    The five frozen v1 fields come first and are unchanged. Everything after them
    is the WP-41 additive block (ADR-0033 decision 4): all optional, all defaulted
    to ``None``, and all omitted from the serialised form while unset, so an event
    written before this block existed still round-trips byte-for-byte.

    ``exit_code`` is reported, never interpreted
    -------------------------------------------
    This contract deliberately contains NO mapping from ``exit_code == 0`` to
    success, completion or a passed check. A zero exit code means the process
    ended normally and nothing more: ``grep`` finding nothing, a test runner whose
    suite was skipped, and a build that printed no result all exit 0. Whether a
    check passed is decided by ``RuleVerifier`` from declared criteria; whether an
    effect landed is decided by settlement (``outcome``). Reading success out of
    ``exit_code`` here would manufacture a verdict this layer has no authority to
    reach (design plan §4.3.2, §8.3).
    """

    invocation_id: StrictStr
    tool: StrictStr
    outcome: StrictStr
    effect_class: StrictStr
    evidence_refs: list[StrictStr] = []

    # --- WP-41 additive detail: command, timing, output, files, grouping -------
    # Desensitised command text. Never the raw argv: the caller redacts before it
    # builds the payload (PC-03 `RAW_ARGS_PERSISTED=NO`, runner.py:170).
    command_text: StrictStr | None = None
    # Whether desensitising `command_text` actually removed something. Carried so
    # the UI can label a copy "已隐藏敏感参数" only when that is true (§8.3).
    command_text_redacted: StrictBool | None = None
    command_cwd: StrictStr | None = None
    command_started_at: StrictStr | None = None
    exit_code: StrictInt | None = None
    duration_ms: StrictInt | None = None
    stdout_lines: StrictInt | None = None
    stderr_lines: StrictInt | None = None
    output_preview: StrictStr | None = None
    # Explicit, never inferred. `validate_shape` below refuses a preview that does
    # not say whether it was cut.
    output_preview_truncated: StrictBool | None = None
    file_changes: list[ToolFileChange] | None = None
    batch: ToolBatchAttribution | None = None

    @model_serializer(mode="wrap")
    def _omit_unset_details(self, handler) -> dict[str, Any]:
        """Drop the additive fields while they are unset; never touch the frozen five.

        This is what keeps old events byte-identical. Declaring a field with a
        ``None`` default is not enough on its own: ``model_dump`` materialises
        every declared field, so an untouched v1 payload would grow twelve
        ``null`` keys and ``store.append_event``'s ``json.dumps`` would write
        different bytes than it wrote yesterday.

        ``exclude_none=True`` is not available as a ``ConfigDict`` key in pydantic
        v2, and ``Field(exclude_if=...)`` needs pydantic >= 2.12 while this project
        pins ``pydantic>=2.0,<3.0``. A wrap serializer is the mechanism that works
        across the whole declared range.

        Only ``None`` is dropped. ``0``, ``False`` and ``""`` are real recorded
        facts and survive -- an ``exit_code`` of 0 that vanished would be a
        different kind of lie.
        """
        data = handler(self)
        for name in TOOL_SETTLED_DETAIL_FIELDS:
            if data.get(name) is None:
                data.pop(name, None)
        return data

    @model_validator(mode="after")
    def validate_shape(self) -> "ToolSettledPayload":
        """Internal consistency of the additive block.

        One rule, and it is the one the design plan makes non-negotiable: a
        preview must state whether it was truncated. "截断必须提示，不能默默省略
        错误" (§4.3.2). A reader that had to guess from the preview's length would
        be inferring a fact the writer knew -- exactly the class of inference §8.3
        forbids.
        """
        if self.output_preview is not None and self.output_preview_truncated is None:
            raise ValueError(
                "output_preview requires output_preview_truncated: a preview must say whether it was cut"
            )
        return self


class QuestionRaisedPayload(EventPayload):
    question_id: StrictStr
    question: StrictStr
    session_id: StrictStr


class AnswerAdmittedPayload(EventPayload):
    question_id: StrictStr
    answer_digest: StrictStr
    closed: StrictBool = True


class CheckpointSavedPayload(EventPayload):
    checkpoint_id: StrictStr
    phase: StrictStr
    journal_digest: StrictStr | None = None


class VerificationStartedPayload(EventPayload):
    report_ref: StrictStr
    gate_order_version: StrictStr


class VerificationFinishedPayload(EventPayload):
    report_ref: StrictStr
    conclusion: StrictStr
    blocked_gates: list[StrictStr] = []


class RunTerminalPayload(EventPayload):
    terminal_outcome: StrictStr
    terminal_kind: StrictStr
    verified: StrictBool


class ExperienceRecordedPayload(EventPayload):
    experience_ref: StrictStr
    safety_facts_observed: list[StrictStr] = []


class CriterionProposedPayload(EventPayload):
    """A request to change what counts as done. It decides nothing (ADR-0040 §3).

    The proposed form is written out rather than referenced, because the acceptance has
    to prove it accepted *this* text: ``proposal_digest`` is what the acceptance records,
    and a proposal whose content nobody kept could not be checked against anything.
    """

    proposal_id: StrictStr
    description: StrictStr
    evidence_method: StrictStr
    evidence_paths: list[StrictStr] = []
    proposal_digest: StrictStr
    raised_by: StrictStr
    reason: StrictStr
    authority_revision: StrictInt = Field(default=0, ge=0)


class CriterionAcceptedPayload(EventPayload):
    """The one authority-bearing append in v1: a human decided what counts as done.

    It is a permission event, not an observation, so it deliberately is not an
    ``EvidenceRecord`` -- those carry ``volatility`` / ``env_fingerprint`` and mean "the
    world was seen to be this way" (ADR-0040 §7). What is recorded here instead:

    * ``proposal_id`` + ``proposal_digest`` -- the chain it closes, and the content hash
      that lets a later reader check that what was accepted is what was proposed;
    * ``criterion_id`` -- the name the decision gives, minted at acceptance;
    * ``accepted_by`` -- an ABSTRACT principal (ruling R6). ``local_operator`` is the only
      value v1 accepts; a username, home directory or machine id here would turn an
      authority record into a disclosure of who ran the machine;
    * ``base_authority_revision`` / ``resulting_authority_revision`` -- the acceptance is
      one link in a chain, and a reader must be able to tell which link it claims to be.
      These are per-task authority revisions, NOT ``TaskSpec.spec_version``: that field is
      this build's contract semantics and ``EvidenceRecord`` refuses any value outside
      ``SUPPORTED_SPEC_VERSIONS``, so bumping it per acceptance would widen ADR-0036 to
      let new evidence be stamped with a version no build understands;
    * ``spec_version`` + ``policy_version`` -- which contract and which verification policy
      the decision was made under, both read from the existing single number lines.

    Provenance is structural, not asserted: the envelope's ``correlation_id`` and
    ``run_id`` plus the ``proposal_id`` say which chain and which request this closes. A
    free-text "came from the UI" field would be a self-report, and a self-report is what
    every boundary in this feature exists to refuse.
    """

    proposal_id: StrictStr
    proposal_digest: StrictStr
    criterion_id: StrictStr
    accepted_by: StrictStr
    base_authority_revision: StrictInt
    resulting_authority_revision: StrictInt
    spec_version: StrictInt
    policy_version: StrictStr
    logical_key: StrictStr


PAYLOAD_MODELS: Mapping[EventKind, type[EventPayload]] = {
    EventKind.TASK_CREATED: TaskCreatedPayload,
    EventKind.MESSAGE_ADMITTED: MessageAdmittedPayload,
    EventKind.RUN_LEASE_ACQUIRED: RunLeaseAcquiredPayload,
    EventKind.RUN_LEASE_RELEASED: RunLeaseReleasedPayload,
    EventKind.RUN_LEASE_LOST: RunLeaseLostPayload,
    EventKind.MODEL_REQUEST_STARTED: ModelRequestStartedPayload,
    EventKind.MODEL_RESPONSE_ASSEMBLED: ModelResponseAssembledPayload,
    EventKind.DECISION_VALIDATED: DecisionValidatedPayload,
    EventKind.TOOL_INTENT_RECORDED: ToolIntentRecordedPayload,
    EventKind.AUTHORIZATION_DECIDED: AuthorizationDecidedPayload,
    EventKind.APPROVAL_REQUESTED: ApprovalRequestedPayload,
    EventKind.APPROVAL_RESOLVED: ApprovalResolvedPayload,
    EventKind.TOOL_EXECUTION_STARTED: ToolExecutionStartedPayload,
    EventKind.TOOL_SETTLED: ToolSettledPayload,
    EventKind.QUESTION_RAISED: QuestionRaisedPayload,
    EventKind.ANSWER_ADMITTED: AnswerAdmittedPayload,
    EventKind.CHECKPOINT_SAVED: CheckpointSavedPayload,
    EventKind.VERIFICATION_STARTED: VerificationStartedPayload,
    EventKind.VERIFICATION_FINISHED: VerificationFinishedPayload,
    EventKind.RUN_TERMINAL: RunTerminalPayload,
    EventKind.EXPERIENCE_RECORDED: ExperienceRecordedPayload,
    EventKind.CRITERION_PROPOSED: CriterionProposedPayload,
    EventKind.CRITERION_ACCEPTED: CriterionAcceptedPayload,
    EventKind.DOOM_LOOP_TRIGGERED: DoomLoopTriggeredPayload,
    EventKind.DOOM_LOOP_ADVISORY: DoomLoopAdvisoryPayload,
}


class UnknownEventKind(ValueError):
    """A kind that is not part of the frozen v1 vocabulary."""


class EventSchemaViolation(ValueError):
    """A payload that does not satisfy its kind's schema."""


class EventEnvelope(StrictModel):
    """One typed event. Frozen: append-only is a property of the type, not a convention.

    ``occurred_at`` is supplied by the caller rather than defaulted to "now" so that a
    replayed or injected event keeps the time it claims, instead of acquiring the time
    it was reconstructed.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: StrictStr
    kind: EventKind
    schema_version: StrictStr = EVENT_SCHEMA_VERSION
    correlation_id: StrictStr
    occurred_at: StrictStr
    run_id: StrictStr | None = None
    task_id: StrictStr | None = None
    sequence: StrictInt | None = None
    payload: dict[str, Any]


def resolve_kind(kind: str | EventKind) -> EventKind:
    if isinstance(kind, EventKind):
        return kind
    try:
        return EventKind(str(kind).strip().upper())
    except ValueError as error:
        raise UnknownEventKind(
            f"{kind!r} is not one of the {len(EventKind)} v1 event kinds"
        ) from error


def validate_payload(kind: str | EventKind, payload: dict[str, Any]) -> EventPayload:
    """Validate a payload against its kind's model, or say why it cannot be.

    Returning the parsed model (rather than True) means the caller persists validated
    data, not the dict it hoped was valid -- the two differ whenever a schema coerces.
    """
    resolved = resolve_kind(kind)
    model = PAYLOAD_MODELS[resolved]
    try:
        return model(**payload)
    except ValidationError as error:
        raise EventSchemaViolation(f"{resolved.value} payload rejected: {error}") from error


def build_event(
    kind: str | EventKind,
    *,
    event_id: str,
    correlation_id: str,
    occurred_at: str,
    payload: dict[str, Any],
    run_id: str | None = None,
    task_id: str | None = None,
    sequence: int | None = None,
) -> EventEnvelope:
    """The only constructor callers should use: it validates before it returns.

    Build the envelope by hand and a payload's schema is not applied at all -- the
    envelope only checks that ``payload`` is a dict. Validating here makes the schema
    the writer's responsibility instead of the reader's problem.
    """
    resolved = resolve_kind(kind)
    if not event_id:
        raise EventSchemaViolation("an event needs a non-empty event_id")
    if not correlation_id:
        raise EventSchemaViolation(
            "an event needs a correlation_id: a chain that cannot be followed cannot be audited"
        )
    validated = validate_payload(resolved, payload)
    return EventEnvelope(
        event_id=event_id,
        kind=resolved,
        correlation_id=correlation_id,
        occurred_at=occurred_at,
        run_id=run_id,
        task_id=task_id,
        sequence=sequence,
        payload=validated.model_dump(mode="json"),
    )

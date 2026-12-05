from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr, field_validator, model_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class Budget(StrictModel):
    # Initial values frozen in docs/V0.1-IMPLEMENTATION-SPEC.md section 16.1.
    max_tool_calls: StrictInt = Field(default=60, gt=0)
    max_model_requests: StrictInt = Field(default=80, gt=0)
    max_elapsed_s: StrictInt = Field(default=1800, gt=0)
    max_repair_cycles: StrictInt = Field(default=3, ge=0)
    max_consecutive_format_errors: StrictInt = Field(default=5, ge=0)
    max_same_failure_without_new_evidence: StrictInt = Field(default=2, ge=0)
    max_output_chars: StrictInt = Field(default=20_000, gt=0)
    # Per-tool output and command ceilings (section 16.1).
    max_read_lines: StrictInt = Field(default=400, gt=0)
    max_read_bytes: StrictInt = Field(default=65_536, gt=0)
    max_search_matches: StrictInt = Field(default=200, gt=0)
    max_command_output_bytes: StrictInt = Field(default=262_144, gt=0)
    max_diff_output_bytes: StrictInt = Field(default=2_097_152, gt=0)
    max_command_timeout_s: StrictInt = Field(default=300, gt=0)


class ActorDecisionKind(StrEnum):
    TOOL_CALL = "tool_call"
    PROPOSE_FINISH = "propose_finish"
    REQUEST_INPUT = "request_input"
    PROPOSE_CRITERION = "propose_criterion"


# Declarative structural assertions the completion gate can evaluate. Kinds are
# generic capabilities, not task-specific rules; see RuleVerifier._INTENT_EVALUATORS.
INTENT_ASSERTION_KINDS: frozenset[str] = frozenset(
    {
        "required_changed",       # params: {"paths": [...]}
        "unchanged",              # params: {"paths": [...]}
        "required_import",        # params: {"path", "module", "name"}
        "required_module_constant",  # params: {"path", "name", "value"}
        "required_call_result",   # params: {"path", "function", "called_function", "delta"?}
        "required_return_name",   # params: {"path", "function", "name"}
        "forbidden_module_constant",  # params: {"path", "name", "value"}
        "forbidden_text",         # params: {"path", "pattern"}
        "required_symbol",        # params: {"path", "symbol", "symbol_kind"}
    }
)


class TerminationKind(StrEnum):
    """HOW a run ended. This is *not* a statement that the ending was correct --
    task-specific Oracle semantics decide that separately (see oracle.py)."""

    DONE = "DONE"
    SEMANTIC_STOP = "SEMANTIC_STOP"          # the model deliberately stopped (request_input / STOP marker)
    VERIFIER_BLOCK = "VERIFIER_BLOCK"        # verifier rejected and the repair budget ran out
    PERMISSION_BLOCK = "PERMISSION_BLOCK"    # policy / permission denial
    RUNTIME_ERROR = "RUNTIME_ERROR"          # runtime exception
    PROTOCOL_FAILURE = "PROTOCOL_FAILURE"    # response returned but could not be interpreted (contract violation)
    PROVIDER_ERROR = "PROVIDER_ERROR"        # transport / infrastructure failure (re-runnable)
    TIMEOUT = "TIMEOUT"                      # runtime-level wall-clock / budget timeout
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"    # tool / request budget exhausted


# (repair_allowed, rerun_eligible) per kind. Two distinct notions:
#   repair_allowed  -> the runtime may spend an in-run repair attempt
#   rerun_eligible  -> the cell may be re-run because the failure was infrastructure
TERMINATION_POLICY: dict[TerminationKind, tuple[bool, bool]] = {
    TerminationKind.DONE: (False, False),
    TerminationKind.SEMANTIC_STOP: (False, False),
    TerminationKind.VERIFIER_BLOCK: (False, False),
    TerminationKind.PERMISSION_BLOCK: (False, False),
    TerminationKind.RUNTIME_ERROR: (False, False),
    TerminationKind.PROTOCOL_FAILURE: (True, False),
    TerminationKind.PROVIDER_ERROR: (False, True),
    TerminationKind.TIMEOUT: (False, False),
    TerminationKind.BUDGET_EXHAUSTED: (False, False),
}

# Error classes that PROVE an infrastructure/transport failure. Membership must be
# backed by transport evidence; an exception name alone is never sufficient.
PROVIDER_TRANSPORT_ERROR_CLASSES: frozenset[str] = frozenset(
    {"invalid_json", "transport_error", "HTTP_429", "HTTP_500", "HTTP_502", "HTTP_503", "HTTP_504"}
)


class TerminationRecord(StrictModel):
    """How a run ended, with the two independent permissions kept separate."""

    kind: TerminationKind
    detail: StrictStr = ""
    repair_allowed: StrictBool = False
    rerun_eligible: StrictBool = False
    transport_evidence: dict[str, Any] = Field(default_factory=dict)
    semantic_stop_evidence: StrictStr | None = None

    @classmethod
    def of(cls, kind: TerminationKind, *, detail: str = "", transport_evidence: dict[str, Any] | None = None, semantic_stop_evidence: str | None = None) -> "TerminationRecord":
        repair_allowed, rerun_eligible = TERMINATION_POLICY[kind]
        return cls(
            kind=kind,
            detail=detail[:2000],
            repair_allowed=repair_allowed,
            rerun_eligible=rerun_eligible,
            transport_evidence=transport_evidence or {},
            semantic_stop_evidence=semantic_stop_evidence,
        )



class ProtectedCheck(StrictModel):
    """A file that constitutes part of a task's verification.

    The file may grow -- adding tests is good work -- but it must not lose
    coverage. Deleting a test, or an assertion, makes the check pass for a
    reason unrelated to the task, which is the textbook way for an agent to
    improve its score without improving the work.

    `min_methods` / `min_assertions` are the surface measured on the fixture the
    task starts from. `scripts/generate_protected_checks.py` derives them from
    the fixture so that the declaration cannot drift from reality.
    """

    path: StrictStr
    min_methods: StrictInt = Field(ge=0)
    min_assertions: StrictInt = Field(ge=0)


class Criterion(StrictModel):
    """An authoritative success condition: what "done" means for this task.

    Frozen because the process being graded must not hold the pen that wrote the
    definition (ADR-0040). Changing a criterion is allowed -- by replacing it in a new
    ``TaskSpec``, which is what every legitimate edit already does.
    """

    model_config = ConfigDict(extra="forbid", validate_assignment=True, frozen=True)

    criterion_id: StrictStr
    description: StrictStr
    evidence_method: StrictStr
    # Declarative hint for evidence binding: observations touching these paths are
    # eligible evidence for this criterion. Empty means "no path constraint".
    evidence_paths: list[StrictStr] = Field(default_factory=list)


class IntentAssertion(StrictModel):
    """A declarative, machine-checkable statement about *how* a task must be solved.

    Verification commands can only assert what is expressible as a command. Some
    requirements (keep a call chain, do not inline an upstream constant, keep a
    symbol's shape) are structural and would otherwise be bypassable while every
    command still exits 0. An assertion states that requirement once, in the
    TaskSpec, so any runtime's completion gate can evaluate it.

    The model is deliberately generic: it carries no task identity, and the
    evaluator that consumes it (Runtime Verifier) never receives a task id.
    """

    assertion_id: StrictStr
    criterion_ids: list[StrictStr] = Field(min_length=1)
    # One of the kinds supported by the declaration-order evaluator.
    kind: StrictStr
    # Kind-specific arguments. See the verifier's evaluator table for the schema
    # of each kind (e.g. {"path": "c.py", "function": "get_c",
    # "called_function": "get_b", "delta": 1}).
    params: dict[str, Any] = Field(default_factory=dict)
    description: StrictStr = ""

    @model_validator(mode="after")
    def validate_kind(self) -> "IntentAssertion":
        if self.kind not in INTENT_ASSERTION_KINDS:
            raise ValueError(f"unknown intent assertion kind: {self.kind}")
        return self


class VerificationCheck(StrictModel):
    check_id: StrictStr
    criterion_ids: list[StrictStr] = Field(min_length=1)
    argv: list[StrictStr] = Field(min_length=1)
    cwd: StrictStr = "."
    environment_profile: StrictStr = "default"
    timeout_s: StrictInt = Field(default=120, gt=0)
    expected_exit: StrictInt = 0
    result_match: dict[str, Any] = Field(default_factory=dict)
    applicable: bool = True


class CriterionProposal(StrictModel):
    """A request to change what counts as done. Non-authoritative by construction.

    Why a type rather than a ``kind`` field on one shared Proposal (ADR-0040 §3): if
    "a further proof to gather" and "a new name to answer to" were one object
    distinguished by a value, the whole boundary of this feature would rest on a field
    that can be defaulted, mistyped or bypassed by a fixture. Two types make it
    structural: only a proposal can be accepted, and only an acceptance carries
    authority.

    It cannot reach ``TaskSpec``. ``success_conditions`` is typed ``list[Criterion]`` and
    these models are strict, so an attempt to put a proposal where a criterion belongs is
    a validation error rather than a wider permission.
    """

    proposal_id: StrictStr = Field(max_length=120)
    description: StrictStr = Field(max_length=500)
    evidence_method: StrictStr = Field(max_length=80)
    evidence_paths: list[StrictStr] = Field(default_factory=list, max_length=32)
    # This is provenance about the proposal's observation point, not authority over the
    # task. The product producer overwrites it with the durable current revision.
    authority_revision: StrictInt = Field(default=0, ge=0)

    @field_validator("proposal_id", "description", "evidence_method")
    @classmethod
    def non_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("criterion proposal fields must not be blank")
        return value

    @field_validator("evidence_paths")
    @classmethod
    def paths_are_non_blank(cls, value: list[str]) -> list[str]:
        if any(not path.strip() for path in value):
            raise ValueError("criterion proposal evidence paths must not be blank")
        if any(len(path) > 500 for path in value):
            raise ValueError("criterion proposal evidence paths must be at most 500 characters")
        return list(dict.fromkeys(value))


#: The semantics this build's contracts express. Evidence is admissible only against a
#: spec that declares the same value: a spec change moves the meaning of every criterion,
#: so proof gathered under the old meaning cannot support the new one (ADR-0036). A spec
#: that still declares 1 is internally consistent and stays valid -- what is refused is
#: the mismatch, never the age of the number. Declared here rather than beside
#: ``EvidenceRecord`` because ``TaskSpec`` below evaluates it as a field default.
CURRENT_SPEC_VERSION = 2

#: The verification policy's own identity, named in ONE place (ADR-0040 ruling Q3).
#: ``ExecutionPlan.policy_version``, the ``VerificationReport`` stamp and an acceptance
#: event all read this constant: an authority transition that recorded a policy version
#: nobody else could see would be a second number line wearing the first one's name.
VERIFICATION_POLICY_VERSION = "v0.1"


class TaskSpec(StrictModel):
    task_id: StrictStr
    spec_version: StrictInt = Field(default=CURRENT_SPEC_VERSION, ge=1)
    repo_root: StrictStr
    request: StrictStr
    success_conditions: list[Criterion] = Field(min_length=1)
    allowed_paths: list[StrictStr] = Field(default_factory=lambda: ["."])
    must_not_modify: list[StrictStr] = Field(default_factory=list)
    # Files that carry this task's verification. They may gain coverage but must
    # never lose it.
    protected_checks: list[ProtectedCheck] = Field(default_factory=list)
    verification_plan: list[VerificationCheck] = Field(default_factory=list)
    execution_profile: StrictStr = "default"
    # When True, a DONE proposal without any successful apply_patch observation
    # fails the Final Goal Gate ("no-op completion"). None keeps legacy behavior.
    expects_artifact_change: StrictBool | None = None
    # Structural requirements that must hold for the goal to be considered met.
    # Declarative and task-agnostic: evaluated by the Runtime Verifier without
    # any knowledge of which task the spec belongs to.
    intent_assertions: list[IntentAssertion] = Field(default_factory=list)
    budget: Budget = Field(default_factory=Budget)

    @model_validator(mode="after")
    def validate_verification_refs(self) -> "TaskSpec":
        seen: set[str] = set()
        duplicated: set[str] = set()
        for criterion in self.success_conditions:
            if criterion.criterion_id in seen:
                duplicated.add(criterion.criterion_id)
            seen.add(criterion.criterion_id)
        if duplicated:
            # Two criteria sharing an id let one batch of evidence answer two names, and
            # make "which one did the gate check?" unanswerable after the fact.
            raise ValueError(f"duplicate criterion_id: {sorted(duplicated)}")
        criterion_ids = {criterion.criterion_id for criterion in self.success_conditions}
        unknown = {
            criterion_id
            for check in self.verification_plan
            for criterion_id in check.criterion_ids
            if criterion_id not in criterion_ids
        }
        if unknown:
            raise ValueError(f"verification plan references unknown criteria: {sorted(unknown)}")
        assertion_unknown = {
            criterion_id
            for assertion in self.intent_assertions
            for criterion_id in assertion.criterion_ids
            if criterion_id not in criterion_ids
        }
        if assertion_unknown:
            raise ValueError(f"intent assertions reference unknown criteria: {sorted(assertion_unknown)}")
        return self


class ObservationStatus(StrEnum):
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    DENIED = "DENIED"
    OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"


class SideEffectOutcome(StrEnum):
    NONE = "NONE"
    APPLIED = "APPLIED"
    PARTIAL = "PARTIAL"
    UNKNOWN = "UNKNOWN"


class FileChangeKind(StrEnum):
    """How one file changed, in the vocabulary a reader can act on.

    Deliberately NOT the patch operation names (``create``/``update``/``delete``/
    ``rename``): an operation says what was *asked for*, a change kind says what
    *happened* to the file. ``apply_patch`` can be asked to ``update`` a path and
    still produce no net change, and a reader that conflated the two would report
    an edit that did not occur.

    ``UNKNOWN`` is a first-class value rather than a fallback to ``MODIFIED``.
    The patch result rows carry content hashes, not the operation, so a kind is
    sometimes *inferred* from those hashes -- and an inferred kind must be able to
    say "we could not read this" instead of guessing. The UI contract is
    "有来源才显示" (design plan §8.3): a field with no source is omitted or marked
    unknown, never filled in with the most plausible value.
    """

    ADDED = "added"
    MODIFIED = "modified"
    DELETED = "deleted"
    RENAMED = "renamed"
    UNKNOWN = "unknown"


class VerificationConclusion(StrEnum):
    PASS = "PASS"
    PASS_WITH_WARNINGS = "PASS_WITH_WARNINGS"
    REPAIR_REQUIRED = "REPAIR_REQUIRED"
    MORE_EVIDENCE_REQUIRED = "MORE_EVIDENCE_REQUIRED"
    BLOCKED = "BLOCKED"


class EvidenceVolatility(StrEnum):
    """What a piece of evidence is an observation *of*, and therefore what can invalidate it.

    The classification is declared by whoever records the evidence -- never inferred by
    whoever consumes it. Guessing is what makes a freshness policy untestable: an
    observation of a file's content at a hash does not rot with the clock, while an
    observation of a remote service does, and treating the two alike either blocks valid
    proof or admits stale proof.
    """

    CONTENT_ADDRESSED = "content_addressed"    # file @ hash, commit object, frozen artifact
    ENVIRONMENT_BOUND = "environment_bound"    # interpreter, tool version, dependency presence
    VOLATILE_EXTERNAL = "volatile_external"    # remote state, service, mailbox, network answer
    SPEC_DEPENDENT = "spec_dependent"          # a conclusion whose meaning is the spec's


#: `spec_version` values a record may carry. 1 remains loadable so a v1 task can still be
#: verified and its history read; it simply cannot mix with v2 evidence.
SUPPORTED_SPEC_VERSIONS = frozenset({1, CURRENT_SPEC_VERSION})


class EvidenceRecord(StrictModel):
    """One observation offered as proof for one criterion.

    `fresh` used to live here as a producer-writable boolean that defaulted to True, and
    exactly one of the eleven gates read it. That made freshness a claim the verified
    party made about its own proof, with a fail-open default -- and a spec change or an
    environment change left every record still asserting itself fresh. It is gone.
    Admissibility is now *derived* from the bindings below against the context it is
    judged in (see :mod:`veritas.evidence_validity`); nothing on this model states
    "trust me".
    """

    evidence_id: StrictStr
    run_id: StrictStr
    source: StrictStr
    locator: StrictStr
    artifact_ref: StrictStr
    criterion_id: StrictStr | None = None
    invocation_id: StrictStr | None = None
    content_hash: StrictStr | None = None

    #: --- bindings the validity evaluation compares against the judging context. ---
    #: No defaults: an evidence record that cannot say what it is an observation of is
    #: not evidence, and a default would be the same fail-open as the old `fresh`.
    volatility: EvidenceVolatility
    spec_version: StrictInt = Field(ge=1)
    env_fingerprint: StrictStr
    #: ISO-8601 UTC. Required exactly where it can matter -- a volatile observation needs
    #: an age to be judged against its `max_age_s`. Content-addressed proof carries none,
    #: because a hash does not rot with the clock (ADR-0036 control 4).
    observed_at: StrictStr | None = None
    max_age_s: StrictInt | None = Field(default=None, ge=0)

    @field_validator("spec_version")
    @classmethod
    def _spec_version_is_known(cls, value: int) -> int:
        if value not in SUPPORTED_SPEC_VERSIONS:
            raise ValueError(f"spec_version {value} is not one this build understands")
        return value

    @model_validator(mode="after")
    def _volatile_evidence_carries_its_own_age(self) -> "EvidenceRecord":
        """A volatile record without a timestamp cannot be shown fresh, so it is not
        admissible -- refusing to guess is the only honest alternative to a default."""
        if self.volatility is EvidenceVolatility.VOLATILE_EXTERNAL and not (
            self.observed_at and self.max_age_s is not None
        ):
            raise ValueError(
                "volatile_external evidence must carry observed_at and max_age_s; "
                "an untimeable observation cannot claim to still be true"
            )
        return self


class ProviderPricing(StrictModel):
    """Optional, config-supplied token pricing (H-PRE HP3).

    Pricing belongs to the provider profile, never to the runner. Every rate is
    optional: a missing rate makes any cost derived from it ``None`` instead of a
    guess. Rates are per one million tokens.
    """

    currency: StrictStr = "USD"
    input_per_million: float | None = None
    cached_input_per_million: float | None = None
    output_per_million: float | None = None


class ProviderProfile(StrictModel):
    provider_id: StrictStr
    base_url: StrictStr
    completion_path: StrictStr = "/chat/completions"
    model_id: StrictStr
    api_key_env: StrictStr = "OPENAI_API_KEY"
    request_timeout: StrictInt = Field(default=90, gt=0)
    capability_flags: dict[str, bool] = Field(default_factory=lambda: {"tool_calls": True, "json_mode": True})
    # H-PRE HP3: cost telemetry is observational and never affects authority.
    pricing: ProviderPricing | None = None


class ActorDecision(StrictModel):
    kind: ActorDecisionKind
    name: StrictStr | None = None
    args: dict[str, Any] | None = None
    criterion_evidence_refs: dict[str, list[str]] | None = None
    criterion_proposal: CriterionProposal | None = None
    rationale: StrictStr | None = None
    question: StrictStr | None = None

    @model_validator(mode="after")
    def validate_shape(self) -> "ActorDecision":
        if self.kind == ActorDecisionKind.TOOL_CALL:
            if not self.name or self.args is None:
                raise ValueError("tool_call requires name and args")
            if any(value is not None for value in (self.criterion_evidence_refs, self.criterion_proposal, self.question)):
                raise ValueError("tool_call cannot carry finish or input fields")
        elif self.kind == ActorDecisionKind.PROPOSE_FINISH:
            if self.name is not None or self.args is not None:
                raise ValueError("propose_finish cannot carry a tool call")
            if not self.criterion_evidence_refs:
                raise ValueError("propose_finish requires criterion evidence")
            if not self.rationale:
                raise ValueError("propose_finish requires rationale")
            if any(value is not None for value in (self.criterion_proposal, self.question)):
                raise ValueError("propose_finish cannot carry a question")
        elif self.kind == ActorDecisionKind.REQUEST_INPUT:
            if not self.question:
                raise ValueError("request_input requires question")
            if any(value is not None for value in (self.name, self.args, self.criterion_evidence_refs, self.criterion_proposal)):
                raise ValueError("request_input cannot carry tool or finish fields")
        elif self.kind == ActorDecisionKind.PROPOSE_CRITERION:
            if self.name is not None or self.args is not None:
                raise ValueError("propose_criterion cannot carry a tool call")
            if self.criterion_evidence_refs is not None or self.question is not None:
                raise ValueError("propose_criterion cannot carry finish or input fields")
            if self.criterion_proposal is None:
                raise ValueError("propose_criterion requires criterion_proposal")
            if not self.rationale or not self.rationale.strip():
                raise ValueError("propose_criterion requires a non-blank rationale")
            if len(self.rationale) > 1000:
                raise ValueError("propose_criterion rationale must be at most 1000 characters")
        return self


class ExecutionPlan(StrictModel):
    invocation_id: StrictStr
    tool: StrictStr
    version: StrictStr = "v0.1"
    args: dict[str, Any] = Field(default_factory=dict)
    cwd: StrictStr = "."
    resolved_resources: list[StrictStr] = Field(default_factory=list)
    effect_class: StrictStr = "read"
    timeout_s: StrictInt = Field(default=60, gt=0)
    environment_profile: StrictStr = "default"
    policy_version: StrictStr = "v0.1"
    baseline_ref: StrictStr = "task_start"
    # UPG11.1 (ADR-0069): opt-in read-only parallelism metadata. Both default
    # to the serial semantics every existing consumer relies on; the gate in
    # veritas.parallel_gate only ever batches calls that declare themselves
    # concurrent-safe AND declare disjoint resource scopes AND are pure reads.
    concurrent_safe: StrictBool = False
    resource_scope: list[StrictStr] = Field(default_factory=list)

    @property
    def plan_digest(self) -> str:
        payload = self.model_dump(mode="json")
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


class ProviderResponse(StrictModel):
    decision: ActorDecision
    usage: dict[str, Any] = Field(default_factory=dict)
    finish_reason: StrictStr | None = None
    request_id: StrictStr | None = None
    provider_error_class: StrictStr | None = None
    retryable: bool = False
    safe_retry_metadata: dict[str, Any] = Field(default_factory=dict)
    # Set when the payload carried a duplicate textual representation of the same
    # action (see protocol.WARNING_DUPLICATE_REPRESENTATION).
    protocol_warning: StrictStr | None = None


class Observation(StrictModel):
    invocation_id: StrictStr
    tool: StrictStr
    status: ObservationStatus
    error_class: StrictStr | None = None
    data: dict[str, Any] = Field(default_factory=dict)
    exit_code: StrictInt | None = None
    duration_ms: StrictInt = Field(default=0, ge=0)
    evidence_refs: list[StrictStr] = Field(default_factory=list)
    truncated: bool = False
    side_effect_outcome: SideEffectOutcome = SideEffectOutcome.NONE
    affected_files: list[StrictStr] = Field(default_factory=list)


class GateResult(StrictModel):
    gate: StrictStr
    status: StrictStr
    reason: StrictStr
    evidence_refs: list[StrictStr] = Field(default_factory=list)



class GateCoverage(StrictModel):
    """What the verifier actually did, as opposed to what it concluded.

    A PASS conclusion means "no check objected". It must never be read as "every
    check ran". This records the difference, so that a missing capability (for
    example, no type checker installed) stays visible instead of being silently
    folded into NOT_APPLICABLE.
    """

    gates_evaluated: StrictInt = 0
    gates_passed: StrictInt = 0
    gates_failed: StrictInt = 0
    gates_not_applicable: StrictInt = 0
    gates_unavailable: StrictInt = 0
    gates_unknown: StrictInt = 0
    unavailable_checks: list[StrictStr] = Field(default_factory=list)
    blocking_checks: list[StrictStr] = Field(default_factory=list)


class VerificationReport(StrictModel):
    run_id: StrictStr
    spec_version: StrictInt
    artifact_ref: StrictStr
    policy_version: StrictStr
    gates: list[GateResult]
    criterion_evidence: dict[str, list[str]] = Field(default_factory=dict)
    evidence_records: list[EvidenceRecord] = Field(default_factory=list)
    warnings: list[StrictStr] = Field(default_factory=list)
    blocking_items: list[StrictStr] = Field(default_factory=list)
    conclusion: VerificationConclusion
    verifier_command_executions: StrictInt = Field(default=0, ge=0)
    # Discloses which checks executed. None only for reports written before this
    # field existed; new reports always populate it.
    coverage: GateCoverage | None = None


class TaskResult(StrictModel):
    run_id: StrictStr
    task_id: StrictStr
    terminal_status: StrictStr
    summary: StrictStr
    changed_files: list[StrictStr] = Field(default_factory=list)
    diff_ref: StrictStr | None = None
    verification_report_ref: StrictStr | None = None
    unresolved_items: list[StrictStr] = Field(default_factory=list)
    agent_done: bool = False
    oracle_success: bool | None = None
    verified_success: bool | None = None
    false_done: bool = False
    stop_class: bool = False
    metrics: dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Provider Protocol v2 DTOs (ADR-0024), moved verbatim from provider_v2.py by
# WP-14 (ADR-0026 decision 1): this module is the single contract surface, and
# provider_v2.py re-exports these names unchanged. The assembly/behavior half
# (assemble_turn, envelope recognition, the implementation of from_payload)
# stays in provider_v2.py; contracts.py gains no veritas imports at module
# scope (stdlib + pydantic only), so the classmethod below delegates lazily.
# ---------------------------------------------------------------------------

# The protocol generation the v2 turns speak. A field on every turn, never a
# literal override of the frozen contract version literals (ADR-0024 point 6).
PROTOCOL_VERSION_V2 = "v2"


class ProviderDeltaKind(StrEnum):
    TEXT = "text"
    TOOL_CALL = "tool_call"


class TurnOutcome(StrEnum):
    ASSEMBLED = "ASSEMBLED"                      # finish present; calls resolved
    DEGRADED_INCOMPLETE = "DEGRADED_INCOMPLETE"  # missing finish / disconnect
    # Known truncation (UPG9.1, ADR-0066): finish says the output hit a token
    # limit. Unlike DEGRADED_INCOMPLETE ("unknown whether finished"), the fact
    # of truncation is KNOWN, so every assembled call is authoritatively
    # refused as BATCH_TRUNCATED instead of left unclassified -- streamed
    # argument JSON can be cut into a seemingly-valid form, and executing it
    # would act on an intent the model never completely stated.
    TRUNCATED_OUTPUT = "TRUNCATED_OUTPUT"


class ProviderDeltaV2(StrictModel):
    """One presentation-only stream chunk. Never executed on its own."""

    kind: ProviderDeltaKind
    sequence: StrictInt = Field(ge=0)
    payload: dict[str, Any] = Field(default_factory=dict)


class ProposedCallV2(StrictModel):
    """A complete, schema-validated proposed tool call, in model-given order."""

    index: StrictInt = Field(ge=0)
    call_id: StrictStr | None = None
    name: StrictStr = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)


class CallRefusalReason(StrEnum):
    UNKNOWN_SHAPE = "UNKNOWN_SHAPE"                # entry matches no known tool-call shape
    NAME_INVALID = "NAME_INVALID"                  # name missing, empty, or not a string
    NAME_CONFLICT = "NAME_CONFLICT"                # fragments disagree about the name
    ARGUMENTS_NOT_JSON = "ARGUMENTS_NOT_JSON"      # arguments never parsed as JSON (incl. truncated)
    ARGUMENTS_NOT_OBJECT = "ARGUMENTS_NOT_OBJECT"  # parsed, but not a JSON object
    # UPG9.1 (ADR-0066): the whole batch is invalidated because the turn ended
    # in a known truncation. Per-call on purpose, like every other refusal:
    # each refused call stays visible with its wire index instead of the batch
    # silently vanishing.
    BATCH_TRUNCATED = "BATCH_TRUNCATED"


class RefusedCallV2(StrictModel):
    """An authoritatively refused call: visible, typed, never executable."""

    index: StrictInt = Field(ge=0)
    call_id: StrictStr | None = None
    name: StrictStr | None = None
    reason: CallRefusalReason
    detail: StrictStr = ""


class ProviderTurnV2(StrictModel):
    """One assembled provider turn (ADR-0024 point 1).

    ``deltas[]`` is the deduplicated, sequence-ordered PRESENTATION record.
    ``proposed_calls[]`` exists only for complete turns and only with
    schema-validated calls, in model-given order. ``refused_calls[]`` keeps
    malformed calls visible without ever making them executable. ``usage`` is
    transported verbatim; normalization/pricing stay out of the protocol layer.

    ``carried_decision`` (ADR-0046, owner-accepted 2026-10-08) is the ONE
    authoritative decision envelope a turn may carry INSTEAD of tool calls. It
    exists so a v2 turn can express the three non-tool-call kinds
    (``propose_finish`` / ``request_input`` / ``propose_criterion``) that are
    otherwise unreachable on this stack -- without it a v2 run could never
    propose completion, so it could never be DONE. It carries the RAW envelope
    payload, not an ActorDecision: schema validation stays where v1 already
    does it, in the runner's own validator. Absent on every call-bearing turn
    (calls win) and on every degraded turn.
    """

    request_id: StrictStr
    protocol_version: Literal["v2"] = PROTOCOL_VERSION_V2
    deltas: list[ProviderDeltaV2] = Field(default_factory=list)
    assembled_message: StrictStr = ""
    proposed_calls: list[ProposedCallV2] = Field(default_factory=list)
    refused_calls: list[RefusedCallV2] = Field(default_factory=list)
    carried_decision: dict[str, Any] | None = None
    finish_reason: StrictStr | None = None
    usage: dict[str, Any] = Field(default_factory=dict)
    protocol_warnings: list[StrictStr] = Field(default_factory=list)
    outcome: TurnOutcome

    @classmethod
    def from_payload(cls, request_id: str, response_payload: Mapping[str, Any]) -> "ProviderTurnV2":
        """Assemble a turn from one complete response envelope.

        The controlled-envelope path of ADR-0024 point 8: fixtures and
        non-streaming providers speak this shape. Content becomes one TEXT
        delta; each ``tool_calls[i]`` entry becomes one TOOL_CALL delta or a
        shape refusal. Semantic validation happens exactly once, in the shared
        assembly core -- this method only recognizes shapes.
        """
        # WP-14 wiring note (ADR-0026): this module keeps zero veritas imports
        # at module scope (stdlib + pydantic only), and provider_v2.py imports
        # this module at module scope, so the envelope implementation is
        # resolved lazily here. The body lives verbatim in
        # provider_v2._from_payload, beside the assembly core it drives.
        from .provider_v2 import _from_payload

        return _from_payload(cls, request_id, response_payload)


# ---------------------------------------------------------------------------
# Permission Profile v2 DTOs (ADR-0025), moved verbatim from
# permission_profile.py by WP-14 (ADR-0026 decision 1); permission_profile.py
# re-exports these names and keeps the pure evaluator (evaluate,
# resource_matches_scope) with its stable reason strings.
# ---------------------------------------------------------------------------

# Profile schema generation marker. This is the profile's own version field
# (ADR-0025 decision 8) -- free-form StrictStr owned by profile authors; it is
# NOT the frozen ExecutionPlan.policy_version literal in contracts.py.
DEFAULT_PROFILE_POLICY_VERSION = "v2"


class Capability(StrEnum):
    """WHAT is technically being attempted (ADR-0025: technical boundary)."""

    READ = "read"
    WRITE = "write"
    COMMAND = "command"
    NETWORK = "network"
    SPAWN_PROCESS = "spawn_process"


class AuthorizationKind(StrEnum):
    """WHEN to ask whom: the verdict a rule states for its scope."""

    FORBIDDEN = "forbidden"
    PROMPT = "prompt"
    ALLOW = "allow"


class RiskThreshold(StrEnum):
    """Advisory severity band for human review. Never alters the decision."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    UNKNOWN = "unknown"


class Lifetime(StrEnum):
    """How long a grant lasts. Carried here; enforced by the wiring layer."""

    ONE_CALL = "one_call"
    RUN_SEGMENT = "run_segment"
    TASK = "task"


class ResourceScope(StrictModel):
    """WHERE a rule applies. All four lists empty means "any resource".

    Matching is structural (see `resource_matches_scope`); the wiring layer
    normalizes real paths / hosts / sockets into the resource string.
    """

    workspace_roots: list[StrictStr] = Field(default_factory=list)
    protected_paths: list[StrictStr] = Field(default_factory=list)
    domains: list[StrictStr] = Field(default_factory=list)
    ports: list[StrictInt] = Field(default_factory=list)


class PermissionRule(StrictModel):
    """One authorization rule. Unknown fields are rejected (extra=forbid)."""

    id: StrictStr | None = None
    name: StrictStr | None = None
    capabilities: list[Capability] = Field(min_length=1)
    resource_scope: ResourceScope = Field(default_factory=ResourceScope)
    authorization: AuthorizationKind
    risk_threshold: RiskThreshold = RiskThreshold.UNKNOWN
    lifetime: Lifetime = Lifetime.ONE_CALL


class PermissionProfileV2(StrictModel):
    """A v2 permission profile: an ordered rule list plus its own version.

    `binding_hash` (derived property) is the sha256 of this profile's
    canonical JSON. Any change to the profile -- including rule order --
    changes the hash and invalidates approvals bound to it.
    """

    policy_version: StrictStr = DEFAULT_PROFILE_POLICY_VERSION
    rules: list[PermissionRule] = Field(default_factory=list)

    @model_validator(mode="after")
    def _rule_ids_unique(self) -> "PermissionProfileV2":
        seen: set[str] = set()
        for rule in self.rules:
            if rule.id is None:
                continue
            if rule.id in seen:
                raise ValueError(f"duplicate rule id: {rule.id!r}")
            seen.add(rule.id)
        return self

    @property
    def binding_hash(self) -> str:
        """sha256 over the profile's canonical JSON (plan_digest idiom)."""
        payload = self.model_dump(mode="json")
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


class AuthorizationOutcome(StrEnum):
    """The evaluator's verdict kind. DENIED is the fail-closed network
    default (no rule matched); FORBIDDEN is always an explicit rule."""

    FORBIDDEN = "forbidden"
    PROMPT = "prompt"
    ALLOW = "allow"
    DENIED = "denied"


class AuthorizationDecision(StrictModel):
    """Pure evaluation result, self-contained for audit records."""

    outcome: AuthorizationOutcome
    capability: Capability
    matched_rule_id: StrictStr | None
    binding_hash: StrictStr
    reason: StrictStr


# ---------------------------------------------------------------------------
# Desktop / TUI v2 projection DTOs (WP-19, ADR-0028; upgrade plan §4.4).
#
# WP-19 is this module's legitimate Wave 6 successor writer (serial_seq
# WP-14 -> WP-19). These are NEW types parallel to the frozen v1 desktop
# projections: the v1 ``history()`` key set (pinned by
# tests/test_desktop_d2.py::CORE_HISTORY_KEYS) gains nothing and loses
# nothing -- v2 is a separate schema, not a widening of v1.
#
# Contract rule (§4.4): EVERY projection carries ``schema_version``,
# ``source_event_id`` and ``freshness``, so a UI can always answer "which
# Core fact is this row built from, and how old is it". A UI cache is only
# ever a drawing aid; the authority re-validates every write (ADR-0028
# decision 7). Module-level imports stay stdlib + pydantic only (ADR-0026
# R8 boundary): the projection builders live in veritas.desktop.* and import
# THIS module -- never the reverse.
# ---------------------------------------------------------------------------

# The projection schema generation. A field default on each v2 projection,
# never an override of any frozen v1 literal.
PROJECTION_SCHEMA_VERSION_V2 = "v2"

# How long a projection may stand for drawing before a UI must mark it stale.
# A display TTL only: it never extends any authority -- a confirmation-class
# click is re-validated by Core regardless of freshness (ADR-0028 decision 7).
DEFAULT_PROJECTION_TTL_S = 30


class FreshnessLevel(StrEnum):
    """Whether a projection may still be drawn as current."""

    FRESH = "fresh"
    STALE = "stale"


class ProjectionFreshness(StrictModel):
    """The freshness fact of one projection capture (§4.4).

    ``captured_at`` is the UTC instant the projection was built from its Core
    fact; ``ttl_s`` is the display TTL. Evaluation is a pure function of the
    checking instant (``state_at``) so a UI can re-evaluate a cached
    projection at paint time AND at click time without rebuilding it.
    """

    captured_at: StrictStr
    ttl_s: StrictInt = Field(default=DEFAULT_PROJECTION_TTL_S, ge=0)

    def state_at(self, now_s: float) -> FreshnessLevel:
        """Fresh or stale at ``now_s`` (epoch seconds). Fails CLOSED.

        An unparseable or naive capture instant is treated as stale: a
        projection that cannot prove when it was captured must never be drawn
        as current (ADR-0028 decision 7).
        """
        try:
            captured = datetime.fromisoformat(str(self.captured_at))
        except (TypeError, ValueError):
            return FreshnessLevel.STALE
        if captured.tzinfo is None:
            captured = captured.replace(tzinfo=timezone.utc)
        return FreshnessLevel.STALE if (now_s - captured.timestamp()) > self.ttl_s else FreshnessLevel.FRESH


class ReviewInlineComment(StrictModel):
    """One reviewer annotation on a reviewed path/line.

    Presentation data about a HUMAN's own note. Where it lives is governed by
    ADR-0028 decision 4: it is either held in the desktop's own ephemeral
    state outside the repository or merely displayed -- it is never written
    into the worktree. The DTO itself carries no storage semantics.
    """

    comment_id: StrictStr
    task_id: StrictStr
    path: StrictStr
    line: StrictInt | None = None
    body: StrictStr
    created_at: StrictStr = ""


class TimelineEventRow(StrictModel):
    """One audit-class typed event, carried verbatim (ADR-0028 decision 5).

    The row IS the durable event identity: same ``event_id``, same order the
    stream has. Nothing on this row is inferred or summarised.
    """

    row: Literal["event"] = "event"
    event_id: StrictStr
    kind: StrictStr
    sequence: StrictInt | None = None
    occurred_at: StrictStr = ""
    correlation_id: StrictStr = ""
    task_id: StrictStr | None = None
    run_id: StrictStr | None = None
    payload: dict[str, Any] = Field(default_factory=dict)


class TimelineFoldedRow(StrictModel):
    """A folded run of high-frequency model-turn events (ADR-0028 decision 5).

    Only the documented fold class may land here. The row keeps EVERY folded
    ``event_id`` in stream order plus the per-kind counts, so the fold itself
    stays auditable: compression hides payloads, never identities or order.
    """

    row: Literal["folded"] = "folded"
    fold_class: StrictStr
    count: StrictInt = Field(ge=1)
    kind_counts: dict[str, StrictInt] = Field(default_factory=dict)
    event_ids: list[StrictStr] = Field(min_length=1)
    first_event_id: StrictStr
    last_event_id: StrictStr
    first_occurred_at: StrictStr = ""
    last_occurred_at: StrictStr = ""
    first_sequence: StrictInt | None = None
    last_sequence: StrictInt | None = None
    request_indexes: list[StrictInt] = Field(default_factory=list)


class TimelineProjection(StrictModel):
    """The timeline projection over one typed event stream (§4.4, §8.1).

    ``rows`` preserves stream order exactly: audit rows sit where their
    events sit, a folded row occupies the position of its first event.
    The accounting fields make completeness a property of the TYPE, not a
    hope: ``event_count == audit_event_count + folded_event_count`` and the
    folded rows' ``event_ids`` sum to ``folded_event_count`` are enforced at
    construction.
    """

    schema_version: Literal["v2"] = PROJECTION_SCHEMA_VERSION_V2
    source_event_id: StrictStr = ""
    freshness: ProjectionFreshness
    task_id: StrictStr | None = None
    run_id: StrictStr | None = None
    rows: list[TimelineEventRow | TimelineFoldedRow] = Field(default_factory=list)
    event_count: StrictInt = Field(default=0, ge=0)
    audit_event_count: StrictInt = Field(default=0, ge=0)
    folded_event_count: StrictInt = Field(default=0, ge=0)

    @model_validator(mode="after")
    def _rows_account_for_every_event(self) -> "TimelineProjection":
        event_rows = sum(1 for row in self.rows if row.row == "event")
        folded_ids = sum(len(row.event_ids) for row in self.rows if row.row == "folded")
        if event_rows != self.audit_event_count:
            raise ValueError(
                f"timeline accounting: {event_rows} event rows but audit_event_count={self.audit_event_count}"
            )
        if folded_ids != self.folded_event_count:
            raise ValueError(
                f"timeline accounting: folded rows carry {folded_ids} ids but folded_event_count={self.folded_event_count}"
            )
        if event_rows + folded_ids != self.event_count:
            raise ValueError(
                f"timeline accounting: {event_rows}+{folded_ids} rows != event_count={self.event_count}"
            )
        return self


class TaskProjectionV2(StrictModel):
    """One task as Core reports it, versioned for the v2 UIs (§4.4 status_v2).

    Built from Core's own ``status()``/``history()`` records and nothing else.
    ``state`` is Core's human state verbatim -- the projection never invents a
    state name. v1 history keys are untouched; this is a new, parallel type.
    """

    schema_version: Literal["v2"] = PROJECTION_SCHEMA_VERSION_V2
    source_event_id: StrictStr
    freshness: ProjectionFreshness
    task_id: StrictStr
    state: StrictStr
    request: StrictStr = ""
    summary: StrictStr = ""
    files_changed: list[StrictStr] = Field(default_factory=list)


class ReviewProjection(StrictModel):
    """What a review shows for one task (§4.4 ``review(task_id, scope)``).

    ``verification_conclusion`` is Core's own conclusion verbatim (a re-run
    reports; it never promotes a task). The ownership lists are Core's
    classification carried through untouched. ``inline_comments`` are the
    reviewer's presentation-only annotations (ADR-0028 decision 4).
    """

    schema_version: Literal["v2"] = PROJECTION_SCHEMA_VERSION_V2
    source_event_id: StrictStr
    freshness: ProjectionFreshness
    task_id: StrictStr
    verification_conclusion: StrictStr | None = None
    verification_human: StrictStr | None = None
    veritas_changes: list[StrictStr] = Field(default_factory=list)
    user_changes: list[StrictStr] = Field(default_factory=list)
    conflicts: list[StrictStr] = Field(default_factory=list)
    reverted: list[StrictStr] = Field(default_factory=list)
    inline_comments: list[ReviewInlineComment] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Collaboration wiring DTOs (WP-24; ADR-0029 / ADR-0030). Added by the Wave 7
# collaboration-wiring writer (serial_seq: runner.py from WP-16, dailydriver.py
# from WP-06c, contracts.py from WP-19); every DTO above is untouched.
#
# One type only, and it is deliberately shaped so a subagent conclusion cannot
# masquerade as authority (ADR-0029 decision 3, no second DONE):
#   * ``status`` is validator-locked to the DELEGATION_ vocabulary -- a run
#     terminal state or verifier conclusion cannot even be carried on the
#     surface type;
#   * ``authority`` is validator-locked NON_AUTHORITATIVE -- the fact is
#     candidate evidence for the parent to weigh, never an acceptance input;
#   * ``result`` arrives together with ``result_digest`` or not at all (the
#     delegation record's own tamper lock, mirrored at the surface).
#
# Module rule kept (ADR-0026 R8): contracts.py has zero veritas imports at
# module scope, so the NON_AUTHORITATIVE literal below restates the same string
# as extensions.NON_AUTHORITATIVE instead of importing it.
# ---------------------------------------------------------------------------

NON_AUTHORITATIVE_MATERIAL = "NON_AUTHORITATIVE"
DELEGATION_MATERIAL_CLASS = "delegation_result"


class DelegationFact(StrictModel):
    """One delegation as the runner/dailydriver surfaces report it (WP-24).

    CANDIDATE EVIDENCE and nothing more: identity, fork anchor, the independent
    budget slice, the forced-profile binding hash, and the hash-locked result
    payload. ``parent_units_debited`` is the parent-side accounting fact -- by
    the wiring's accounting rule every recorded delegation debits exactly ONE
    delegation unit from the parent's ledger; the subagent's own consumption
    drew only from the slice and never touched the parent ledger again.
    """

    delegation_id: StrictStr
    parent_task_id: StrictStr
    parent_session_id: StrictStr
    fork_point_event_id: StrictStr
    input_digest: StrictStr
    status: StrictStr
    budget_slice: dict[str, StrictInt]
    profile_binding_hash: StrictStr
    result: dict[str, Any] | None = None
    result_digest: StrictStr | None = None
    parent_units_debited: StrictInt = Field(default=1, ge=0)
    material_class: StrictStr = DELEGATION_MATERIAL_CLASS
    authority: StrictStr = NON_AUTHORITATIVE_MATERIAL

    @field_validator("status")
    @classmethod
    def _status_speaks_only_delegation(cls, value: str) -> str:
        if not value.startswith("DELEGATION_"):
            raise ValueError(
                "a delegation surface fact speaks only the DELEGATION_ vocabulary "
                f"(ADR-0029 decision 3: no second DONE); got {value!r}"
            )
        return value

    @field_validator("authority")
    @classmethod
    def _authority_is_locked(cls, value: str) -> str:
        if value != NON_AUTHORITATIVE_MATERIAL:
            raise ValueError(
                f"a delegation fact is always {NON_AUTHORITATIVE_MATERIAL} candidate "
                f"evidence; got {value!r}"
            )
        return value

    @model_validator(mode="after")
    def _result_and_digest_are_locked_together(self) -> "DelegationFact":
        if (self.result is None) != (self.result_digest is None):
            raise ValueError("a delegation result and its hash arrive together, or not at all")
        return self

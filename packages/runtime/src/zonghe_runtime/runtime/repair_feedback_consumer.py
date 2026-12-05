"""G01 feedback consumer: one bounded, durable failed-check fact for the SAME run.

This is the missing link between a failed *automatic* check and the model. The
Runtime already holds two independent facts:

  * Core's C1 receipt query (``RealCoreClientV05.read_native_check_feedback_v1``)
    and its strict ``NativeRepairFeedbackReceiptV1`` mirror;
  * the C2 diagnostic tool, registered only for a qualified coding non-phase run.

What did not exist is a consumer: something that takes a FAILED automatic check,
decides whether Core's own fact permits a repair prompt, builds a bounded
projection of that fact, and hands it to the model **within the same Native run**
through the existing context path only.

Design boundaries (frozen by C2 DESIGN §7.4/§9, MODEL-RECOVERY-DESIGN §7, G01.1/
G01.2):

  * **Eligibility is the C2 tool's own gate.** An explicit trusted C0
    ``model_coding_nonphase`` policy, no verification phase, a v2 model, a Native
    Core bound as this same broker's budget core and cumulative tool bounds that
    can carry the diagnostic dispatch. Every ordinary run has no consumer at all.
  * **Only a complete, current, final failure becomes a prompt.** ``FINAL_KNOWN``
    + ``CURRENT`` + ``satisfied is False``. ``PENDING_USAGE`` / ``UNKNOWN`` /
    ``CONFLICT`` / ``STALE`` produce no prompt and a named reason.
  * **The prompt is a projection, never a copy.** Task/run ids, authority
    revision, check id, result/residual code, evidence ref, freshness/finality and
    the permitted next actions. No checker source, stdout/stderr, credential,
    artifact body or arbitrary text is ever carried. The fact is size-capped by
    UTF-8 bytes and shrinks only by *dropping whole optional fields*; if the
    minimal complete fact does not fit it refuses — it never truncates into half a
    fact.
  * **Refusals are classified, not guessed.** Only a refusal the Broker itself
    proved never started (``refused_before_start``) may carry a scope suggestion
    projected from the current task authority. ``UNKNOWN_EFFECT``, cancellation
    and non-replayable actions stay stopped with a named reason.
  * **Finite per-round limits.** Max rounds (default 3), max prompt bytes (4096)
    and a repeat-signature threshold (2) live in this module; the loop writes the
    durable facts and stops with a processable reason. No parallel budget store is
    created.
  * **No C3 driver.** This slice hands the prompt to the model inside the same run
    and never re-verifies, re-checks or schedules a second run by itself.

The durable fact is written by ``loop._run_v2`` under the existing log
(``OBSERVATION_RECORDED`` / ``NATIVE_REPAIR_FEEDBACK``) and read back by
``loop._working_material``; that is the only path into the model's context
(``_working_material -> _compile_context -> _model_turn_input``).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, field_validator, model_validator

from .native_repair import canonical_bytes, sha256_canonical

#: The durable event the loop writes for one bounded feedback fact.
FEEDBACK_EVENT = "NATIVE_REPAIR_FEEDBACK"
#: The durable event the loop writes for a named, prompt-free decision.
FEEDBACK_NOTE_EVENT = "NATIVE_REPAIR_FEEDBACK_NOTE"
#: The durable event the loop writes when a finite limit stops the repair loop.
FEEDBACK_STOP_EVENT = "NATIVE_REPAIR_FEEDBACK_STOP"

#: The model-facing action ids the fact may name. Nothing else is ever emitted.
NEXT_ACTION_READ_DIAGNOSTIC = "read_repair_diagnostic"
NEXT_ACTION_PROPOSE_CORRECTED_ACTION = "propose_corrected_action"
NEXT_ACTION_PROPOSE_INSIDE_ALLOWED_PATHS = "propose_action_inside_allowed_paths"
NEXT_ACTIONS = (NEXT_ACTION_READ_DIAGNOSTIC, NEXT_ACTION_PROPOSE_CORRECTED_ACTION,
                NEXT_ACTION_PROPOSE_INSIDE_ALLOWED_PATHS)

#: Finite defaults, all configurable through the constructor.
DEFAULT_MAX_ROUNDS = 3
DEFAULT_MAX_PROMPT_BYTES = 4096
DEFAULT_REPEAT_THRESHOLD = 2
DEFAULT_MAX_EVIDENCE_PER_TURN = 8
MAX_IDENTIFIER_CHARS = 512
MAX_CHECK_ID_CHARS = 128
MAX_RESIDUAL_CHARS = 64
MAX_SCOPE_ENTRIES = 32
MAX_SCOPE_ENTRY_CHARS = 512

#: Core's verifier emits finite machine codes (``exit-1-expected-0``,
#: ``incomplete``, ``result-match-*``). Anything else is omitted, never carried:
#: this is the line that keeps "arbitrary text" out of the projection.
RESIDUAL_CODE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,63}$")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


class FeedbackRefused(RuntimeError):
    """A named local refusal; never a partial fact."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _bounded_identifier(value, limit):
    if type(value) is not str or not value or value.strip() != value:
        raise ValueError("REPAIR_FEEDBACK_IDENTITY_INVALID")
    if len(value) > limit or _CONTROL_CHARS.search(value):
        raise ValueError("REPAIR_FEEDBACK_FIELD_LIMIT")
    return value


Id512 = Annotated[StrictStr, Field(min_length=1, max_length=MAX_IDENTIFIER_CHARS)]
CheckId = Annotated[StrictStr, Field(min_length=1, max_length=MAX_CHECK_ID_CHARS)]
ScopeEntry = Annotated[StrictStr, Field(min_length=1, max_length=MAX_SCOPE_ENTRY_CHARS)]
ResidualCode = Annotated[StrictStr, Field(min_length=1, max_length=MAX_RESIDUAL_CHARS)]


def _identity(value):
    return _bounded_identifier(value, MAX_IDENTIFIER_CHARS)


def _check_id(value):
    return _bounded_identifier(value, MAX_CHECK_ID_CHARS)


def _residual(value):
    if value is None:
        return None
    if type(value) is not str or not RESIDUAL_CODE.match(value):
        raise ValueError("REPAIR_FEEDBACK_RESIDUAL_NOT_A_CODE")
    return value


def _scope_entry(value):
    return _bounded_identifier(value, MAX_SCOPE_ENTRY_CHARS)


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class RepairScopeSuggestionV1(_StrictModel):
    """The current authority's own scope, projected for one proven NOT_STARTED refusal.

    Only the two authority sets the Runtime already holds. No existence claim,
    no permission, no alternative resource, no arbitrary hint text.
    """

    allowed_paths: tuple[ScopeEntry, ...] = Field(max_length=MAX_SCOPE_ENTRIES)
    must_not_modify: tuple[ScopeEntry, ...] = Field(max_length=MAX_SCOPE_ENTRIES)
    note: Literal["propose an action inside allowed_paths; no refused resource is reported"] = \
        "propose an action inside allowed_paths; no refused resource is reported"

    @field_validator("allowed_paths", "must_not_modify", mode="before")
    @classmethod
    def bounded_entries(cls, value):
        if not isinstance(value, (tuple, list)):
            raise ValueError("REPAIR_FEEDBACK_SCOPE_INVALID")
        out = tuple(_scope_entry(item) for item in value)
        if len(out) > MAX_SCOPE_ENTRIES or len(set(out)) != len(out):
            raise ValueError("REPAIR_FEEDBACK_SCOPE_INVALID")
        return tuple(sorted(out))


class RepairFeedbackPromptV1(_StrictModel):
    """One bounded, durable repair fact.

    Two exact shapes, enforced below:

      * ``kind="CHECK_FAILED"`` — a Core C1 receipt fact. Evidence fields required,
        ``refusal_reason``/``scope`` absent.
      * ``kind="REFUSAL_NOT_STARTED"`` — a proven never-started refusal. Scope
        required, evidence fields absent.

    ``round`` is the per-run repair round this fact belongs to. ``signature`` is
    the repeat-detection key over the *failure shape* (not the evidence id), so
    an unchanged failure with a new evidence id is still a repeat.
    """

    version: StrictInt = Field(default=1, ge=1, le=1)
    kind: Literal["CHECK_FAILED", "REFUSAL_NOT_STARTED"]
    feedback_key: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    signature: StrictStr = Field(pattern=r"^[a-f0-9]{64}$")
    round: StrictInt = Field(ge=1)
    run_id: Id512
    task_id: Id512
    authority_revision: StrictInt = Field(ge=1)
    evidence_id: Id512 | None = None
    check_id: CheckId | None = None
    check_status: Literal["SUCCEEDED", "FAILED", "OUTCOME_UNKNOWN"] | None = None
    exit_code: StrictInt | None = None
    residual: ResidualCode | None = None
    freshness: Literal["CURRENT", "STALE"] | None = None
    finality: Literal["FINAL_KNOWN", "PENDING_USAGE", "UNKNOWN", "CONFLICT"] | None = None
    refusal_reason: Id512 | None = None
    scope: RepairScopeSuggestionV1 | None = None
    next_actions: tuple[Literal[NEXT_ACTIONS], ...] = Field(max_length=3)

    @field_validator("version", mode="before")
    @classmethod
    def exact_version(cls, value):
        if type(value) is not int or value != 1:
            raise ValueError("REPAIR_FEEDBACK_VERSION_REQUIRED")
        return value

    @field_validator("run_id", "task_id", mode="before")
    @classmethod
    def bounded_run_identity(cls, value):
        return _identity(value)

    @field_validator("evidence_id", "refusal_reason", mode="before")
    @classmethod
    def bounded_optional_identity(cls, value):
        return None if value is None else _identity(value)

    @field_validator("check_id", mode="before")
    @classmethod
    def bounded_check_id(cls, value):
        return None if value is None else _check_id(value)

    @field_validator("residual", mode="before")
    @classmethod
    def residual_is_a_code(cls, value):
        return _residual(value)

    @field_validator("next_actions", mode="before")
    @classmethod
    def actions_are_a_tuple(cls, value):
        if not isinstance(value, (tuple, list)):
            raise ValueError("REPAIR_FEEDBACK_ACTIONS_INVALID")
        return tuple(value)

    @model_validator(mode="after")
    def exact_shape(self):
        if self.kind == "CHECK_FAILED":
            required = (self.evidence_id, self.check_id, self.check_status, self.freshness, self.finality)
            if any(item is None for item in required) or self.refusal_reason is not None or self.scope is not None:
                raise ValueError("REPAIR_FEEDBACK_CHECK_SHAPE_INVALID")
            if self.freshness != "CURRENT" or self.finality != "FINAL_KNOWN" or self.check_status == "SUCCEEDED":
                # A prompt is only ever built from the one admitted fact shape; the
                # constructor refuses anything else rather than shipping it.
                raise ValueError("REPAIR_FEEDBACK_NOT_A_FAILURE")
        else:
            if self.refusal_reason is None or self.scope is None:
                raise ValueError("REPAIR_FEEDBACK_REFUSAL_SHAPE_INVALID")
            if any(item is not None for item in (self.evidence_id, self.check_id, self.check_status,
                                                 self.exit_code, self.residual, self.freshness, self.finality)):
                raise ValueError("REPAIR_FEEDBACK_REFUSAL_SHAPE_INVALID")
            if self.next_actions != (NEXT_ACTION_PROPOSE_INSIDE_ALLOWED_PATHS,):
                raise ValueError("REPAIR_FEEDBACK_REFUSAL_ACTIONS_INVALID")
        return self

    def canonical_bytes(self) -> bytes:
        return canonical_bytes(self.model_dump(mode="json"))


def feedback_signature(*, check_id, check_status, exit_code, residual, freshness, finality):
    """The failure SHAPE, not the evidence id: an unchanged failure repeats."""
    return sha256_canonical(dict(kind="CHECK_FAILED", check_id=check_id, check_status=check_status,
                                 exit_code=exit_code, residual=residual, freshness=freshness,
                                 finality=finality))


def feedback_key_of(fact):
    """The durable identity of one fact: everything except the envelope and the round."""
    identity = {key: value for key, value in fact.items()
                if key not in ("version", "round", "feedback_key", "signature")}
    return sha256_canonical(identity)


def receipt_outcome(receipt) -> tuple[str, str | None]:
    """The one admission rule. Returns ``("PROMPT", None)`` or ``("NONE", reason)``."""
    if receipt.freshness != "CURRENT":
        return "NONE", "REPAIR_FEEDBACK_STALE"
    if receipt.finality != "FINAL_KNOWN":
        return "NONE", "REPAIR_FEEDBACK_FINALITY_" + str(receipt.finality)
    if receipt.evidence.satisfied is not False:
        return "NONE", "REPAIR_FEEDBACK_CHECK_SATISFIED"
    return "PROMPT", None


def _optional_residual(value):
    if value is None:
        return None
    if type(value) is str and RESIDUAL_CODE.match(value):
        return value
    # A Core reason outside the finite code vocabulary is omitted as a WHOLE
    # optional field; it is never copied, truncated or paraphrased.
    return None


def build_check_prompt(*, receipt, run_id, task_id, authority_revision, round_index):
    """Project the C1 receipt into the bounded prompt. Raises a named refusal."""
    outcome, reason = receipt_outcome(receipt)
    if outcome != "PROMPT":
        raise FeedbackRefused(reason)
    check_id = receipt.demand.check.get("check_id")
    if type(check_id) is not str:
        raise FeedbackRefused("REPAIR_FEEDBACK_CHECK_ID_INVALID")
    signature = feedback_signature(check_id=check_id, check_status=receipt.evidence.status,
                                   exit_code=receipt.evidence.exit_code,
                                   residual=_optional_residual(receipt.evidence.reason),
                                   freshness=receipt.freshness, finality=receipt.finality)
    fact = dict(
        version=1, kind="CHECK_FAILED", signature=signature, round=round_index,
        run_id=run_id, task_id=task_id, authority_revision=authority_revision,
        evidence_id=receipt.evidence.evidence_id, check_id=check_id,
        check_status=receipt.evidence.status, exit_code=receipt.evidence.exit_code,
        residual=_optional_residual(receipt.evidence.reason),
        freshness=receipt.freshness, finality=receipt.finality,
        next_actions=(NEXT_ACTION_READ_DIAGNOSTIC, NEXT_ACTION_PROPOSE_CORRECTED_ACTION),
        refusal_reason=None, scope=None,
    )
    fact["feedback_key"] = feedback_key_of(fact)
    try:
        return RepairFeedbackPromptV1.model_validate(fact)
    except ValueError as exc:
        raise FeedbackRefused("REPAIR_FEEDBACK_PROMPT_INVALID") from exc


def build_refusal_prompt(*, refusal_reason, scope, run_id, task_id, authority_revision, round_index):
    signature = sha256_canonical(dict(kind="REFUSAL_NOT_STARTED", refusal_reason=refusal_reason,
                                      allowed_paths=list(scope.allowed_paths),
                                      must_not_modify=list(scope.must_not_modify)))
    fact = dict(
        version=1, kind="REFUSAL_NOT_STARTED", signature=signature, round=round_index,
        run_id=run_id, task_id=task_id, authority_revision=authority_revision,
        refusal_reason=refusal_reason, scope=scope.model_dump(mode="json"),
        next_actions=(NEXT_ACTION_PROPOSE_INSIDE_ALLOWED_PATHS,),
        evidence_id=None, check_id=None, check_status=None, exit_code=None, residual=None,
        freshness=None, finality=None,
    )
    fact["feedback_key"] = feedback_key_of(fact)
    try:
        return RepairFeedbackPromptV1.model_validate(fact)
    except ValueError as exc:
        raise FeedbackRefused("REPAIR_FEEDBACK_PROMPT_INVALID") from exc


def fit_prompt(prompt, max_bytes):
    """Shrink by dropping whole optional fields, or refuse. Never truncate text.

    Returns ``(prompt, shrunk)``. The shrink order is declared and finite:

      1. the full fact;
      2. the fact without the residual code (an optional diagnostic);
      3. the fact without the residual and without the non-diagnostic next action.

    A refusal prompt has no shrink path: its scope suggestion is the whole point,
    so an over-long one is a named refusal rather than a half-fact.
    """
    limit = max_bytes
    candidates = [prompt]
    if prompt.kind == "CHECK_FAILED":
        candidates.append(prompt.model_copy(update=dict(residual=None)))
        candidates.append(prompt.model_copy(update=dict(
            residual=None, next_actions=(NEXT_ACTION_READ_DIAGNOSTIC,))))
    for index, candidate in enumerate(candidates):
        if len(candidate.canonical_bytes()) <= limit:
            return candidate, index > 0
    raise FeedbackRefused("REPAIR_FEEDBACK_PROMPT_LIMIT")


def render_feedback(prompt) -> str:
    """The one Z3 rendering. Material, never authority."""
    return "CORE_CHECK_FEEDBACK (material, not a verdict): " + \
        canonical_bytes(prompt.model_dump(mode="json")).decode("utf-8")


def classify_repair_refusal(*, refused_before_start, started, outcome_known, cancelled, replayable):
    """Classify one repair-action refusal from facts the Broker actually proved.

    ``NOT_STARTED`` requires the Broker's own never-started proof. Anything that
    started and did not produce a known outcome is ``UNKNOWN_EFFECT``; a control
    stop is ``CANCELLED``; an action the Runtime cannot replay is
    ``NON_REPLAYABLE``. Nothing here infers a classification from a message.
    """
    if refused_before_start is True and started is False:
        return "NOT_STARTED"
    if cancelled is True:
        return "CANCELLED"
    if started is True and outcome_known is not True:
        return "UNKNOWN_EFFECT"
    if replayable is not True:
        return "NON_REPLAYABLE"
    return "UNKNOWN_EFFECT"


REFUSAL_STOP_REASONS = {
    "UNKNOWN_EFFECT": "REPAIR_REFUSAL_UNKNOWN_EFFECT",
    "CANCELLED": "REPAIR_REFUSAL_CANCELLED",
    "NON_REPLAYABLE": "REPAIR_REFUSAL_NON_REPLAYABLE",
}


@dataclass(frozen=True)
class FeedbackDecision:
    """What the consumer decided for one candidate fact."""

    action: str  # PROMPT | REUSE | NONE | STOP
    prompt: RepairFeedbackPromptV1 | None = None
    reason: str = ""
    detail: str = ""


class RepairFeedbackConsumer:
    """The one consumer. Holds no budget store and no second truth.

    ``reconfirm`` is the C2 §9 gate, evaluated again on every use: a session that
    was qualified at construction and is not qualified now produces nothing.
    """

    def __init__(self, *, core, run_id_provider, reconfirm, candidate_evidence=None,
                 max_rounds=DEFAULT_MAX_ROUNDS,
                 max_prompt_bytes=DEFAULT_MAX_PROMPT_BYTES,
                 repeat_threshold=DEFAULT_REPEAT_THRESHOLD,
                 max_evidence_per_turn=DEFAULT_MAX_EVIDENCE_PER_TURN):
        if type(max_rounds) is not int or max_rounds < 1:
            raise ValueError("REPAIR_FEEDBACK_MAX_ROUNDS_INVALID")
        if type(max_prompt_bytes) is not int or max_prompt_bytes < 1:
            raise ValueError("REPAIR_FEEDBACK_MAX_BYTES_INVALID")
        if type(repeat_threshold) is not int or repeat_threshold < 1:
            raise ValueError("REPAIR_FEEDBACK_REPEAT_THRESHOLD_INVALID")
        if type(max_evidence_per_turn) is not int or max_evidence_per_turn < 1:
            raise ValueError("REPAIR_FEEDBACK_EVIDENCE_LIMIT_INVALID")
        if not callable(run_id_provider) or not callable(reconfirm):
            raise ValueError("REPAIR_FEEDBACK_WIRING_REQUIRED")
        self.core = core
        self._run_id_provider = run_id_provider
        self._reconfirm = reconfirm
        #: Where this run's failed automatic-check evidence ids come from. It is
        #: an explicit callback (a test, a Host, or the C1 receipt itself) because
        #: this slice adds no new producer of checks: it consumes facts that
        #: already exist. None means "no candidate evidence", which is a state
        #: this consumer reports rather than invents.
        self._candidate_evidence = candidate_evidence
        self.max_rounds = max_rounds
        self.max_prompt_bytes = max_prompt_bytes
        self.repeat_threshold = repeat_threshold
        self.max_evidence_per_turn = max_evidence_per_turn

    # -- eligibility -------------------------------------------------------------

    def ineligible_reason(self):
        try:
            reason = self._reconfirm()
        except Exception:  # noqa: BLE001 - an unavailable gate is not a qualification
            return "REPAIR_FEEDBACK_QUALIFICATION_UNAVAILABLE"
        if reason is None:
            return None
        return str(reason)

    def eligible(self) -> bool:
        return self.ineligible_reason() is None

    def held_keys(self, log=None) -> tuple:
        """The rendered material keys this run currently holds (MED-3 support).

        Derived from the durable log the caller passes, never from memory, so the
        retention check sees exactly what _feedback_material would render.
        """
        keys = []
        entries = tuple(getattr(log, "entries", ()) or ()) if log is not None else ()
        for chained in entries:
            try:
                item = json.loads(chained.entry.detail)
            except (ValueError, TypeError):
                continue
            if not isinstance(item, dict) or item.get("event") != FEEDBACK_EVENT:
                continue
            payload = {key: value for key, value in item.items()
                       if key not in ("event", "version", "shrunk")}
            try:
                prompt = RepairFeedbackPromptV1.model_validate(payload)
            except ValueError:
                continue
            keys.append(f"core-feedback:{prompt.feedback_key}")
        return tuple(keys)

    def _scope(self):
        try:
            scope = self.core.host_repair_scope()
        except Exception:  # noqa: BLE001
            raise FeedbackRefused("REPAIR_FEEDBACK_SCOPE_UNAVAILABLE") from None
        return scope

    def _run_id(self):
        value = self._run_id_provider()
        if type(value) is not str or not value:
            raise FeedbackRefused("REPAIR_FEEDBACK_RUN_NOT_OPEN")
        return value

    # -- decisions ---------------------------------------------------------------

    def candidate_evidence(self):
        """The failed-check evidence ids this run currently holds, in a stable order.

        Returns a tuple of strings. An absent callback is an empty tuple (a state,
        not a guess), and a callback that raises is reported as no candidates.
        """
        if not callable(self._candidate_evidence):
            return ()
        try:
            values = self._candidate_evidence()
        except Exception:  # noqa: BLE001 - an unavailable source is not evidence
            return ()
        out: list[str] = []
        seen: set[str] = set()
        for value in values or ():
            if type(value) is not str or not value or value in seen:
                continue
            seen.add(value)
            out.append(value)
            if len(out) >= self.max_evidence_per_turn:
                break
        return tuple(out)

    @staticmethod
    def _round_index(prompts):
        rounds = [int(item.get("round", 0)) for item in prompts.values()
                  if isinstance(item, dict) and type(item.get("round")) is int]
        return (max(rounds) if rounds else 0) + 1

    @staticmethod
    def _existing_for_evidence(prompts, evidence_id):
        return [item for item in prompts.values()
                if isinstance(item, dict) and item.get("evidence_id") == evidence_id]

    def consider(self, *, evidence_id, prompts, notes):
        """Decide one failed evidence id. ``prompts``/``notes`` are durable facts."""
        reason = self.ineligible_reason()
        if reason is not None:
            return FeedbackDecision("NONE", reason=reason)
        if type(evidence_id) is not str or not evidence_id:
            return FeedbackDecision("NONE", reason="REPAIR_FEEDBACK_EVIDENCE_INVALID")
        existing = self._existing_for_evidence(prompts, evidence_id)
        if len(existing) > 1:
            return FeedbackDecision("STOP", reason="REPAIR_FEEDBACK_CONFLICT")
        if existing:
            # Review MED-4: reuse is gated on the fact still being current. A
            # re-query whose freshness/finality has moved stops the repair with a
            # named reason instead of driving new authority from stale feedback
            # (G01: 过期反馈不能驱动新 authority).
            try:
                receipt = self.core.read_native_check_feedback_v1(evidence_id=evidence_id)
            except Exception as exc:  # noqa: BLE001
                return FeedbackDecision("STOP", reason="REPAIR_FEEDBACK_RECHECK_UNAVAILABLE",
                                        detail=str(getattr(exc, "code", "") or "CORE_FEEDBACK_UNAVAILABLE"))
            outcome, refusal = receipt_outcome(receipt)
            if outcome != "PROMPT":
                return FeedbackDecision("STOP", reason=refusal)
            # Durable reuse: the fact is already in the log, so a restart re-renders
            # it through _working_material instead of injecting a second copy.
            return FeedbackDecision("REUSE", reason="REPAIR_FEEDBACK_ALREADY_DELIVERED")
        round_index = self._round_index(prompts)
        if round_index > self.max_rounds:
            return FeedbackDecision("STOP", reason="REPAIR_ROUND_LIMIT")
        try:
            receipt = self.core.read_native_check_feedback_v1(evidence_id=evidence_id)
        except Exception as exc:  # noqa: BLE001 - a Core refusal is a named fact
            return FeedbackDecision("NONE", reason="REPAIR_FEEDBACK_QUERY_REFUSED",
                                    detail=str(getattr(exc, "code", "") or "CORE_FEEDBACK_UNAVAILABLE"))
        outcome, refusal = receipt_outcome(receipt)
        if outcome != "PROMPT":
            return FeedbackDecision("NONE", reason=refusal)
        try:
            scope = self._scope()
            prompt = build_check_prompt(receipt=receipt, run_id=self._run_id(), task_id=scope.task_id,
                                        authority_revision=scope.authority_revision, round_index=round_index)
            prompt, shrunk = fit_prompt(prompt, self.max_prompt_bytes)
        except FeedbackRefused as exc:
            return FeedbackDecision("NONE", reason=exc.code)
        repeats = sum(1 for item in prompts.values()
                      if isinstance(item, dict) and item.get("signature") == prompt.signature)
        if repeats >= self.repeat_threshold:
            return FeedbackDecision("STOP", reason="REPAIR_REPEAT_SIGNATURE_NO_NEW_EVIDENCE")
        return FeedbackDecision("PROMPT", prompt=prompt,
                                reason="REPAIR_FEEDBACK_PROMPT_SHRUNK" if shrunk else "")

    def consider_refusal(self, *, classification, refusal_reason, scope_snapshot, prompts, notes):
        """Decide one classified repair-action refusal.

        Only ``NOT_STARTED`` produces a fact; every other class is a named stop.
        The scope suggestion comes from the CURRENT task authority the loop holds,
        never from the refusal message.
        """
        reason = self.ineligible_reason()
        if reason is not None:
            return FeedbackDecision("NONE", reason=reason)
        if classification != "NOT_STARTED":
            return FeedbackDecision("STOP", reason=REFUSAL_STOP_REASONS.get(
                classification, "REPAIR_REFUSAL_UNKNOWN_EFFECT"))
        if type(refusal_reason) is not str or not refusal_reason:
            return FeedbackDecision("NONE", reason="REPAIR_FEEDBACK_REFUSAL_REASON_INVALID")
        allowed = tuple(sorted(set(getattr(scope_snapshot, "allowed_paths", ()) or ())))
        protected = tuple(sorted(set(getattr(scope_snapshot, "must_not_modify", ()) or ())))
        # Review LOW-7: a scope suggestion with no paths is not actionable.
        if not allowed:
            return FeedbackDecision("STOP", reason="REPAIR_REFUSAL_NO_SCOPE")
        identity = sha256_canonical(dict(kind="REFUSAL_NOT_STARTED", refusal_reason=refusal_reason,
                                         allowed_paths=list(allowed), must_not_modify=list(protected)))
        # Review LOW-9: a repeating identical refusal must reach its named
        # threshold instead of looping to max_turns on silent REUSE.
        repeats_identity = sum(1 for item in prompts.values()
                               if isinstance(item, dict) and item.get("signature") == identity)
        if repeats_identity >= self.repeat_threshold:
            return FeedbackDecision("STOP", reason="REPAIR_REPEAT_SIGNATURE_NO_NEW_EVIDENCE")
        if repeats_identity:
            return FeedbackDecision("REUSE", reason="REPAIR_FEEDBACK_ALREADY_DELIVERED")
        round_index = self._round_index(prompts)
        if round_index > self.max_rounds:
            return FeedbackDecision("STOP", reason="REPAIR_ROUND_LIMIT")
        try:
            scope = RepairScopeSuggestionV1(allowed_paths=allowed, must_not_modify=protected)
            live = self._scope()
            prompt = build_refusal_prompt(refusal_reason=refusal_reason, scope=scope,
                                          run_id=self._run_id(), task_id=live.task_id,
                                          authority_revision=live.authority_revision,
                                          round_index=round_index)
            prompt, _shrunk = fit_prompt(prompt, self.max_prompt_bytes)
        except (FeedbackRefused, ValueError) as exc:
            return FeedbackDecision("NONE", reason=getattr(exc, "code", "REPAIR_FEEDBACK_PROMPT_INVALID"))
        repeats = sum(1 for item in prompts.values()
                      if isinstance(item, dict) and item.get("signature") == prompt.signature)
        if repeats >= self.repeat_threshold:
            return FeedbackDecision("STOP", reason="REPAIR_REPEAT_SIGNATURE_NO_NEW_EVIDENCE")
        return FeedbackDecision("PROMPT", prompt=prompt)

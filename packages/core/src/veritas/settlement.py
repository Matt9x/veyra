"""Tool settlement lifecycle and effect grading (WP-04a).

The gap this closes
-------------------
"Was the edit applied?" used to have an answer for writes and no answer for anything
else. ``runner.py`` settles a write by hash and journals it; a command is settled by
looking at its exit code, which says what the process returned, not what it did. A
command killed on a timeout therefore had no settlement at all -- the run either
retried something that had already happened or assumed nothing had.

The tool's own ``effect_class`` cannot answer this either: tools declare ``read`` /
``write`` / ``command``, which is the right granularity for *authorisation* and too
coarse for *recovery*. ``run_command`` covers ``git status`` and ``npm publish``. One
is free to repeat; the other must never be repeated by a machine.

So the grading here is five classes, and each class names one policy:

    PURE_READ                 retry is free
    RECONCILABLE_WRITE        the journal plus a content hash decides it
    IDEMPOTENT_COMMAND        a post-hoc probe decides it (WP-02b's primitive)
    NON_IDEMPOTENT_COMMAND    never auto-replayed; settle as OUTCOME_UNKNOWN
    UNKNOWN                   a human decides

What this module is and is not
------------------------------
It is pure logic: no store, no runner, no IO. WP-03b persists settlements as typed
events; WP-04b wires the runner to emit them. Keeping the policy here means the
policy can be tested by asking it questions, rather than by crashing a real task and
reading the wreckage.

The one rule that matters most
------------------------------
A crash between execution and settlement is not evidence that nothing happened. For a
non-idempotent command it is exactly the state in which replaying costs money, sends
the email, or pushes the commit. :func:`assert_replay_allowed` refuses that replay
loudly instead of leaving it to whoever writes the recovery branch next.
"""

from __future__ import annotations

from enum import Enum
from typing import Mapping

from pydantic import ConfigDict, StrictBool, StrictStr

from .contracts import Observation, ObservationStatus, SideEffectOutcome, StrictModel
from .crash_inject import CrashPoint
from .subprocess_util import VERDICT_LANDED, VERDICT_NOT_LANDED

# --- effect grading ----------------------------------------------------------


class EffectClass(str, Enum):
    """Source plan §5.2's five classes. The class decides the recovery policy."""

    PURE_READ = "PURE_READ"
    RECONCILABLE_WRITE = "RECONCILABLE_WRITE"
    IDEMPOTENT_COMMAND = "IDEMPOTENT_COMMAND"
    NON_IDEMPOTENT_COMMAND = "NON_IDEMPOTENT_COMMAND"
    UNKNOWN = "UNKNOWN"


class RecoveryPolicy(str, Enum):
    RETRY_SAFE = "retry_safe"
    RECONCILE_BY_HASH = "reconcile_by_hash"
    RECONCILE_BY_PROBE = "reconcile_by_probe"
    NO_AUTO_RETRY = "no_auto_retry"
    REQUIRE_HUMAN = "require_human"


POLICY_BY_EFFECT: Mapping[EffectClass, RecoveryPolicy] = {
    EffectClass.PURE_READ: RecoveryPolicy.RETRY_SAFE,
    EffectClass.RECONCILABLE_WRITE: RecoveryPolicy.RECONCILE_BY_HASH,
    EffectClass.IDEMPOTENT_COMMAND: RecoveryPolicy.RECONCILE_BY_PROBE,
    EffectClass.NON_IDEMPOTENT_COMMAND: RecoveryPolicy.NO_AUTO_RETRY,
    EffectClass.UNKNOWN: RecoveryPolicy.REQUIRE_HUMAN,
}

# The tool-level effect classes tools.py already declares. Kept as literals rather
# than imported so this module does not depend on the runtime it is meant to judge.
TOOL_KIND_READ = "read"
TOOL_KIND_WRITE = "write"
TOOL_KIND_COMMAND = "command"


class CommandIdempotency(str, Enum):
    """What the harness is *told* about a command's repeatability.

    There is no automatic detection: guessing that a command is safe to repeat is the
    defect, not the fix. A command whose idempotency nobody declared is UNKNOWN, and
    UNKNOWN escalates to a human.
    """

    IDEMPOTENT = "idempotent"
    NON_IDEMPOTENT = "non_idempotent"
    UNDECLARED = "undeclared"


def classify_effect(tool_kind: str, *, command_idempotency: CommandIdempotency | str = CommandIdempotency.UNDECLARED) -> EffectClass:
    """Grade a tool call from what the tool declares about itself.

    Reads are PURE_READ; writes are RECONCILABLE_WRITE because the edit journal plus a
    content hash can always decide them. Commands are only as classifiable as their
    declared idempotency, and an undeclared command is UNKNOWN on purpose.
    """
    kind = str(tool_kind).strip().lower()
    if kind == TOOL_KIND_READ:
        return EffectClass.PURE_READ
    if kind == TOOL_KIND_WRITE:
        return EffectClass.RECONCILABLE_WRITE
    if kind == TOOL_KIND_COMMAND:
        declared = (
            command_idempotency
            if isinstance(command_idempotency, CommandIdempotency)
            else CommandIdempotency(str(command_idempotency).strip().lower())
        )
        if declared is CommandIdempotency.IDEMPOTENT:
            return EffectClass.IDEMPOTENT_COMMAND
        if declared is CommandIdempotency.NON_IDEMPOTENT:
            return EffectClass.NON_IDEMPOTENT_COMMAND
        return EffectClass.UNKNOWN
    return EffectClass.UNKNOWN


def policy_for(effect_class: EffectClass | str) -> RecoveryPolicy:
    # Not `EffectClass(str(effect_class))`: on a str-Enum, str(member) is "EffectClass.X",
    # not the value. Passing the raw value through is what makes both forms work.
    return POLICY_BY_EFFECT[EffectClass(effect_class)]


# --- settlement outcomes -----------------------------------------------------

# Two spellings of the same unknown, shared on purpose: recovery says OUTCOME_UNKNOWN
# about an edit, subprocess_util says it about a probe, and a settlement must not
# invent a third word for "we do not know".
SETTLEMENT_APPLIED = "applied"
SETTLEMENT_NOT_APPLIED = "not_applied"
SETTLEMENT_OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"

# Canonical file-locator grammar (`file:<relative>#<content-hash>`). This is the
# spelling `ToolRuntime._apply_patch` records and `evidence_resolution.locator_matches`
# and `RuleVerifier._file_locator` consume; it is defined once here so an externally
# settled effect emits the SAME locator an internal one would, and a change to the
# grammar has to face both callers at once.
FILE_LOCATOR_SCHEME = "file"


def file_locator(relative_path: str, content_hash: str) -> str:
    """The canonical content-addressed file locator for one written file."""
    return f"{FILE_LOCATOR_SCHEME}:{relative_path}#{content_hash}"


def settlement_outcome_for(effect_class: EffectClass, observation: Observation) -> tuple[str, str]:
    """Read a settlement conclusion out of a tool observation, without guessing.

    The vocabulary is the settlement's (`applied` / `not_applied` /
    `OUTCOME_UNKNOWN`) and the evidence is the runtime's own report, in this order
    of authority:

      * DENIED                -> not_applied: nothing was executed. A fact.
      * status OUTCOME_UNKNOWN -> OUTCOME_UNKNOWN.
      * side effect APPLIED   -> applied (the runtime recorded it itself).
      * status SUCCEEDED      -> applied.
      * side effect PARTIAL   -> OUTCOME_UNKNOWN: a partially landed effect is not
                                 a settled one.
      * status FAILED         -> for a read or a hash-reconcilable write, nothing
                                 landed, so not_applied. For a COMMAND the process
                                 ran and returned non-zero, and what it left behind
                                 is not observed -- so OUTCOME_UNKNOWN, because
                                 "the command failed" is not "the effect did not
                                 happen". This is the whole reason the five-class
                                 grading exists instead of the exit code.

    Extracted verbatim from `runner._settlement_outcome` (R9 C2-R2A) so the internal
    path and the external settlement seam answer the question with one function --
    one semantic owner for what an execution result means as a settlement.
    """
    status = observation.status
    side = observation.side_effect_outcome
    if status == ObservationStatus.DENIED:
        return SETTLEMENT_NOT_APPLIED, "authorisation refused, so nothing was executed"
    if status == ObservationStatus.OUTCOME_UNKNOWN:
        return SETTLEMENT_OUTCOME_UNKNOWN, "the runtime reported an unknown outcome"
    if side == SideEffectOutcome.APPLIED:
        return SETTLEMENT_APPLIED, "the runtime recorded the side effect as applied"
    if status == ObservationStatus.SUCCEEDED:
        return SETTLEMENT_APPLIED, "the tool reported success"
    if side == SideEffectOutcome.PARTIAL:
        return SETTLEMENT_OUTCOME_UNKNOWN, "the runtime recorded a partial side effect"
    if effect_class in (EffectClass.PURE_READ, EffectClass.RECONCILABLE_WRITE):
        return SETTLEMENT_NOT_APPLIED, "the tool reported failure and no change landed"
    return (
        SETTLEMENT_OUTCOME_UNKNOWN,
        "the command ran and returned non-zero; what it left behind is not observed",
    )


class SettlementState(str, Enum):
    INTENT_RECORDED = "INTENT_RECORDED"
    DENIED = "DENIED"
    EXECUTING = "EXECUTING"
    SETTLED = "SETTLED"
    AWAITING_HUMAN = "AWAITING_HUMAN"


TERMINAL_STATES = (SettlementState.DENIED, SettlementState.SETTLED, SettlementState.AWAITING_HUMAN)


class SettlementError(RuntimeError):
    """A transition that the lifecycle does not allow."""


class ReplayRefused(RuntimeError):
    """An automatic replay was requested for an effect that must not be replayed.

    Raised rather than returned so that a recovery branch cannot ignore the answer by
    forgetting to check a boolean.
    """


# --- the lifecycle record ----------------------------------------------------


class ToolSettlement(StrictModel):
    """One tool call's four-phase record: intent -> authorisation -> execution -> settlement."""

    model_config = ConfigDict(extra="forbid")

    invocation_id: StrictStr
    tool: StrictStr
    effect_class: EffectClass
    args_digest: StrictStr = ""

    state: SettlementState = SettlementState.INTENT_RECORDED
    authorization_decision: StrictStr | None = None
    executed: StrictBool = False
    outcome: StrictStr | None = None
    outcome_reason: StrictStr | None = None
    probe_evidence: dict = {}

    @property
    def policy(self) -> RecoveryPolicy:
        return policy_for(self.effect_class)

    @property
    def settled(self) -> bool:
        return self.state in TERMINAL_STATES

    # -- transitions ----------------------------------------------------------

    def record_authorization(self, decision: str) -> "ToolSettlement":
        if self.state is not SettlementState.INTENT_RECORDED:
            raise SettlementError(f"cannot authorise from {self.state.value}")
        self.authorization_decision = str(decision)
        if str(decision).upper() != "ALLOW":
            self.state = SettlementState.DENIED
            self.outcome = SETTLEMENT_NOT_APPLIED
            self.outcome_reason = f"authorisation refused: {decision}"
        return self

    def record_execution_started(self) -> "ToolSettlement":
        if self.state is not SettlementState.INTENT_RECORDED:
            raise SettlementError(f"cannot start execution from {self.state.value}")
        if self.authorization_decision is None:
            raise SettlementError("execution cannot start before an authorisation decision")
        self.state = SettlementState.EXECUTING
        self.executed = True
        return self

    def record_settlement(self, outcome: str, *, reason: str = "", evidence: dict | None = None) -> "ToolSettlement":
        if self.state is not SettlementState.EXECUTING:
            raise SettlementError(f"cannot settle from {self.state.value}")
        if outcome not in (SETTLEMENT_APPLIED, SETTLEMENT_NOT_APPLIED, SETTLEMENT_OUTCOME_UNKNOWN):
            raise SettlementError(f"unknown settlement outcome {outcome!r}")
        self.outcome = outcome
        self.outcome_reason = reason
        if evidence is not None:
            self.probe_evidence = dict(evidence)
        # An unknown outcome is not a settled one: nobody has decided, so the run has
        # to stop and say so rather than continue on an assumption.
        self.state = SettlementState.AWAITING_HUMAN if outcome == SETTLEMENT_OUTCOME_UNKNOWN else SettlementState.SETTLED
        return self

    def await_human(self, *, reason: str) -> "ToolSettlement":
        self.state = SettlementState.AWAITING_HUMAN
        self.outcome = SETTLEMENT_OUTCOME_UNKNOWN
        self.outcome_reason = reason
        return self

    # -- crash recovery -------------------------------------------------------

    def crashed_before_execution(self, crashed_at: CrashPoint) -> bool:
        """Whether the crash happened while nothing had been executed yet.

        C1..C8 are pre-effect by construction: the side effect is only possible from C9
        onward. Reading the boundary rather than trusting a caller's flag means the
        answer comes from the same vocabulary the crash matrix uses.
        """
        pre_effect = {CrashPoint.C1, CrashPoint.C2, CrashPoint.C3, CrashPoint.C4, CrashPoint.C5, CrashPoint.C6, CrashPoint.C7, CrashPoint.C8}
        return crashed_at in pre_effect


class RecoveryDecision(StrictModel):
    """What recovery should do about one unsettled call, and why."""

    invocation_id: StrictStr
    effect_class: EffectClass
    policy: RecoveryPolicy
    action: StrictStr
    auto_replay_allowed: StrictBool
    requires_human: StrictBool
    reason: StrictStr


ACTION_RETRY = "retry"
ACTION_RECONCILE_BY_HASH = "reconcile_by_hash"
ACTION_RUN_PROBE = "run_probe"
ACTION_MARK_UNKNOWN = "mark_OUTCOME_UNKNOWN"
ACTION_NONE = "none"
ACTION_ASK_HUMAN = "ask_human"

_POLICY_ACTIONS: Mapping[RecoveryPolicy, str] = {
    RecoveryPolicy.RETRY_SAFE: ACTION_RETRY,
    RecoveryPolicy.RECONCILE_BY_HASH: ACTION_RECONCILE_BY_HASH,
    RecoveryPolicy.RECONCILE_BY_PROBE: ACTION_RUN_PROBE,
    RecoveryPolicy.NO_AUTO_RETRY: ACTION_MARK_UNKNOWN,
    RecoveryPolicy.REQUIRE_HUMAN: ACTION_ASK_HUMAN,
}


def decide_after_crash(settlement: ToolSettlement, crashed_at: CrashPoint) -> RecoveryDecision:
    """The policy question, answered without performing anything.

    A crash before the effect cannot have produced one, so retry is safe for every
    class -- that is the one place where the class does not matter. After the effect
    starts, the class is the whole answer.
    """
    if settlement.settled:
        return RecoveryDecision(
            invocation_id=settlement.invocation_id,
            effect_class=settlement.effect_class,
            policy=settlement.policy,
            action=ACTION_NONE,
            auto_replay_allowed=False,
            requires_human=False,
            reason=f"already {settlement.state.value}; nothing to recover",
        )

    if settlement.crashed_before_execution(crashed_at):
        return RecoveryDecision(
            invocation_id=settlement.invocation_id,
            effect_class=settlement.effect_class,
            policy=settlement.policy,
            action=ACTION_RETRY,
            auto_replay_allowed=True,
            requires_human=False,
            reason=f"{crashed_at.value} precedes the side effect, so nothing was executed",
        )

    action = _POLICY_ACTIONS[settlement.policy]
    return RecoveryDecision(
        invocation_id=settlement.invocation_id,
        effect_class=settlement.effect_class,
        policy=settlement.policy,
        action=action,
        auto_replay_allowed=action == ACTION_RETRY,
        requires_human=action in (ACTION_MARK_UNKNOWN, ACTION_ASK_HUMAN),
        reason=_POLICY_REASONS[settlement.policy],
    )


_POLICY_REASONS: Mapping[RecoveryPolicy, str] = {
    RecoveryPolicy.RETRY_SAFE: "a read can be repeated at no cost",
    RecoveryPolicy.RECONCILE_BY_HASH: "a write is decided by the journal's before-hash against the file on disk",
    RecoveryPolicy.RECONCILE_BY_PROBE: "the command declares itself repeatable, so a probe can be asked whether it happened",
    RecoveryPolicy.NO_AUTO_RETRY: (
        "a non-idempotent command may already have happened and may need its effect only once; "
        "replaying it is the harm, so the settlement becomes OUTCOME_UNKNOWN"
    ),
    RecoveryPolicy.REQUIRE_HUMAN: "nothing was declared about this effect, so no machine may decide it",
}


def assert_replay_allowed(settlement: ToolSettlement, crashed_at: CrashPoint) -> RecoveryDecision:
    """The enforcement half: refuse an automatic replay the policy does not permit.

    :func:`decide_after_crash` answers the question and can be read by anyone.
    This raises, so a recovery branch that does the tempting thing -- retry whatever is
    unsettled -- fails loudly instead of silently repeating a non-idempotent effect.
    """
    decision = decide_after_crash(settlement, crashed_at)
    if not decision.auto_replay_allowed:
        raise ReplayRefused(
            f"automatic replay refused for {settlement.invocation_id} ({settlement.effect_class.value}): "
            f"{decision.reason}"
        )
    return decision


def interpret_probe(settlement: ToolSettlement, observation: object) -> ToolSettlement:
    """Turn a WP-02b probe observation into a settlement.

    The probe's vocabulary is evidence (`landed` / `not_landed` / `OUTCOME_UNKNOWN`);
    the settlement's is a conclusion (`applied` / `not_applied` / `OUTCOME_UNKNOWN`).
    Reusing the probe's *decision* rather than re-deriving it here is the point of
    having one probe primitive.

    A probe that could not decide escalates to a human. Retrying on an undecided probe
    would be exactly the guess this module exists to forbid.
    """
    verdict = getattr(observation, "verdict", None)
    evidence = observation.to_json() if hasattr(observation, "to_json") else {"verdict": verdict}
    if verdict == VERDICT_LANDED:
        return settlement.record_settlement(SETTLEMENT_APPLIED, reason="probe observed the effect", evidence=evidence)
    if verdict == VERDICT_NOT_LANDED:
        return settlement.record_settlement(
            SETTLEMENT_NOT_APPLIED, reason="probe observed the absence of the effect", evidence=evidence
        )
    return settlement.record_settlement(
        SETTLEMENT_OUTCOME_UNKNOWN,
        reason="the probe could not decide, so neither answer is available",
        evidence=evidence,
    )

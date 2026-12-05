"""R5.3 — the effect-recovery policy, **mirrored from Core**, and the settlement probe capability.

The owner's §21:

    "Re-read Core's exact `EffectClass`, `RecoveryPolicy`, `POLICY_BY_EFFECT` and mirror it exactly.
     Do NOT invent a competing taxonomy. … The Runtime may not decide 'looks safe to retry' from tool
     name or model opinion."

The owner's §23:

    "Determine the smallest interface needed. Possible shape: `SettlementProbe` or a capability on
     `ToolAdapter` / `ToolRegistration`. Do NOT add a method to every tool merely for symmetry.
     A probe must be: declared, effect-specific, deterministic where possible, non-authoritative."

Read at Core HEAD `69689ca`, `src/veritas/settlement.py` (no `src/veritas` drift since `55450f0`).
The vocabulary below is Core's, member for member; `CORE_PIN` records where it was read, and a
structural control compares the frozen lists so a rename here is a build failure rather than a quiet
divergence.

---

## What this module takes from Core, and what it deliberately does not

| Core | here |
| --- | --- |
| `EffectClass`, `RecoveryPolicy`, `POLICY_BY_EFFECT` | already mirrored by R2 in `effect_class.py`; re-pinned, not re-mirrored |
| the six recovery actions (`retry`, `reconcile_by_hash`, `run_probe`, `mark_OUTCOME_UNKNOWN`, `none`, `ask_human`) | mirrored as `ACTION_*` |
| `decide_after_crash` | `decide_after_crash(record)` — same shape, but the crash boundary is read from **durable history** rather than from a `CrashPoint` parameter |
| `assert_replay_allowed` (raises rather than returns) | same, and for the same reason |
| `interpret_probe` (`landed` → `applied`, `not_landed` → `not_applied`, else `OUTCOME_UNKNOWN`) | `interpret_probe` |
| `ToolSettlement` / `SettlementState` — Core's own lifecycle record | **not** taken: our lifecycle is `ActionAttempt`'s, and a second state machine for the same attempt would be two owners of one fact |
| `CrashPoint` C1..C8 pre-effect / C9+ | **not** taken as a runtime input: it is test instrumentation here (`tests/crashpoints`), because a production crash point would be a hook in the effect path |

## The one place this module is *stronger* than a transcription

Core reads its pre-effect boundary from a crash-point enum, which is right for a crash matrix. A
Runtime recovering from a real process death has no crash point — the process is simply gone. What it
has is the durable history, and the durable history has exactly one usable boundary:

    an attempt with a durable STARTED may have moved the world; one without it cannot have.

That is why §16 calls a durable `STARTED` *the* line, and why `C2` (authorised, not started) and `C4`
(started, unsettled) get different policies **without** the Runtime needing to know which statement
the process died in. `C3` (started, died before `invoke`) is deliberately treated as `C4`: from
durable history alone the two are indistinguishable, and the harmless reading of an indistinguishable
pair is the one that assumes the effect may have happened.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Mapping, Protocol, runtime_checkable

from .durability import AttemptRecord
from .effect_class import EffectClass, RecoveryPolicy, policy_for

#: Where this vocabulary was read. Recorded so the mirror is checkable rather than asserted.
CORE_PIN: str = "69689ca"
CORE_SOURCE: str = "src/veritas/settlement.py"

# --- the six actions, exactly Core's -------------------------------------------------

ACTION_RETRY = "retry"
ACTION_RECONCILE_BY_HASH = "reconcile_by_hash"
ACTION_RUN_PROBE = "run_probe"
ACTION_MARK_UNKNOWN = "mark_OUTCOME_UNKNOWN"
ACTION_NONE = "none"
ACTION_ASK_HUMAN = "ask_human"

#: Core's `_POLICY_ACTIONS`, mirrored. One action per policy, total.
POLICY_ACTION: Mapping[RecoveryPolicy, str] = {
    RecoveryPolicy.RETRY_SAFE: ACTION_RETRY,
    RecoveryPolicy.RECONCILE_BY_HASH: ACTION_RECONCILE_BY_HASH,
    RecoveryPolicy.RECONCILE_BY_PROBE: ACTION_RUN_PROBE,
    RecoveryPolicy.NO_AUTO_RETRY: ACTION_MARK_UNKNOWN,
    RecoveryPolicy.REQUIRE_HUMAN: ACTION_ASK_HUMAN,
}

PINNED_ACTIONS: tuple[str, ...] = (
    ACTION_RETRY,
    ACTION_RECONCILE_BY_HASH,
    ACTION_RUN_PROBE,
    ACTION_MARK_UNKNOWN,
    ACTION_NONE,
    ACTION_ASK_HUMAN,
)

# --- settlement outcomes, Core's three words ------------------------------------------

SETTLEMENT_APPLIED = "applied"
SETTLEMENT_NOT_APPLIED = "not_applied"
SETTLEMENT_OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"

PINNED_OUTCOMES: tuple[str, ...] = (
    SETTLEMENT_APPLIED,
    SETTLEMENT_NOT_APPLIED,
    SETTLEMENT_OUTCOME_UNKNOWN,
)


class RecoveryDecisionKind(str, Enum):
    """What recovery concluded about one attempt. A *kind*, so a caller cannot read it as a verdict."""

    NOTHING_TO_DO = "NOTHING_TO_DO"
    RETRY = "RETRY"
    PROBE = "PROBE"
    RECONCILE = "RECONCILE"
    UNKNOWN_HUMAN = "UNKNOWN_HUMAN"


@dataclass(frozen=True)
class RecoveryDecision:
    """What recovery should do about one attempt, and why.

    `auto_replay_allowed` is present **and** is not the whole answer: `requires_human` is separate,
    because "a machine may repeat this" and "a human must decide" are different permissions and a
    single boolean would collapse them. Core keeps both fields for the same reason.
    """

    attempt_id: str
    effect_class: EffectClass
    policy: RecoveryPolicy
    action: str
    auto_replay_allowed: bool
    requires_human: bool
    reason: str
    #: The typed conclusion, for a caller that wants to branch without comparing the action string.
    kind: RecoveryDecisionKind = RecoveryDecisionKind.NOTHING_TO_DO

    def detail(self) -> str:
        """The canonical detail a `RECOVERY_SETTLEMENT` entry carries (§70) — facts only."""
        return (
            f"attempt={self.attempt_id} class={self.effect_class.value} "
            f"policy={self.policy.value} action={self.action} "
            f"replay={'yes' if self.auto_replay_allowed else 'no'} "
            f"human={'yes' if self.requires_human else 'no'} reason={self.reason!r}"
        )


class ReplayRefused(RuntimeError):
    """An automatic replay was requested for an effect that must not be replayed.

    Raised rather than returned, mirroring Core's `ReplayRefused` and its reason: *"a recovery branch
    cannot ignore the answer by forgetting to check a boolean."* §24's rule is the one this protects:
    `NON_IDEMPOTENT + UNKNOWN` must never auto-replay, however tempting the retry.
    """


def decide_after_crash(record: AttemptRecord) -> RecoveryDecision:
    """The policy question, answered without performing anything (§21). A pure function.

    Three cases, in the order that matters:

    1. **already resolved** — a KNOWN terminal record (or a refusal) closes the question, so nothing
       to recover. An UNKNOWN settlement is *not* this case: it is a recorded question, and the
       policy is consulted again — which is what lets a later recovery that gains a probe finally
       name the outcome (§45/§47);
    2. **no durable STARTED** — the effect cannot have happened, so a retry is safe for *every*
       class. This is the single place where the class does not decide, and it is Core's rule
       (`decide_after_crash`: *"a crash before the effect cannot have produced one"*);
    3. **durable STARTED, outcome not known** — the effect may have happened, and the class is the
       whole answer. `NON_IDEMPOTENT_COMMAND` becomes `OUTCOME_UNKNOWN` + human; `UNKNOWN` becomes
       human; the two reconcile classes become their probe/hash actions.
    """
    if record.resolved:
        return RecoveryDecision(
            attempt_id=record.attempt_id,
            effect_class=record.effect_class,
            policy=policy_for(record.effect_class),
            action=ACTION_NONE,
            auto_replay_allowed=False,
            requires_human=False,
            reason=f"already {record.phase}; nothing to recover",
            kind=RecoveryDecisionKind.NOTHING_TO_DO,
        )

    if not record.started:
        return RecoveryDecision(
            attempt_id=record.attempt_id,
            effect_class=record.effect_class,
            policy=policy_for(record.effect_class),
            action=ACTION_RETRY,
            auto_replay_allowed=True,
            requires_human=False,
            reason="no durable STARTED, so the effect cannot have happened",
            kind=RecoveryDecisionKind.RETRY,
        )

    policy = policy_for(record.effect_class)
    action = POLICY_ACTION[policy]
    return RecoveryDecision(
        attempt_id=record.attempt_id,
        effect_class=record.effect_class,
        policy=policy,
        action=action,
        auto_replay_allowed=action == ACTION_RETRY,
        requires_human=action in (ACTION_MARK_UNKNOWN, ACTION_ASK_HUMAN),
        reason=POLICY_REASON[policy],
        kind={
            ACTION_RUN_PROBE: RecoveryDecisionKind.PROBE,
            ACTION_RECONCILE_BY_HASH: RecoveryDecisionKind.RECONCILE,
            ACTION_MARK_UNKNOWN: RecoveryDecisionKind.UNKNOWN_HUMAN,
            ACTION_ASK_HUMAN: RecoveryDecisionKind.UNKNOWN_HUMAN,
        }.get(action, RecoveryDecisionKind.NOTHING_TO_DO),
    )


#: Core's `_POLICY_REASONS`, mirrored. A decision whose reason is unstated is a decision nobody can
#: argue with, and the reason is what a human reads at 03:00.
POLICY_REASON: Mapping[RecoveryPolicy, str] = {
    RecoveryPolicy.RETRY_SAFE: "a read can be repeated at no cost",
    RecoveryPolicy.RECONCILE_BY_HASH: (
        "a write is decided by the journal's before-hash against the file on disk"
    ),
    RecoveryPolicy.RECONCILE_BY_PROBE: (
        "the command declares itself repeatable, so a probe can be asked whether it happened"
    ),
    RecoveryPolicy.NO_AUTO_RETRY: (
        "a non-idempotent command may already have happened and may need its effect only once; "
        "replaying it is the harm, so the settlement becomes OUTCOME_UNKNOWN"
    ),
    RecoveryPolicy.REQUIRE_HUMAN: (
        "nothing was declared about this effect, so no machine may decide it"
    ),
}


def assert_replay_allowed(record: AttemptRecord) -> RecoveryDecision:
    """The enforcement half (§24). Raises, so a recovery branch that retries everything fails loudly.

    A retry is not forbidden — §25 says a class Core declares replay-safe *may* be retried. What is
    forbidden is a retry that nobody asked the policy about.
    """
    decision = decide_after_crash(record)
    if not decision.auto_replay_allowed:
        raise ReplayRefused(
            f"automatic replay refused for {record.attempt_id} ({record.effect_class.value}): "
            f"{decision.reason}"
        )
    return decision


# --- the probe capability (§23) -------------------------------------------------------


class ProbeVerdict(str, Enum):
    """What a probe observed. **Evidence, not a conclusion** — Core's own distinction.

    Core's `interpret_probe` docstring: *"The probe's vocabulary is evidence (`landed` / `not_landed`
    / `OUTCOME_UNKNOWN`); the settlement's is a conclusion (`applied` / `not_applied` /
    `OUTCOME_UNKNOWN`)."* The two enums have the same three shapes on purpose and are still two
    types, because a probe that returns a *conclusion* would be the machine deciding what it saw
    means.
    """

    LANDED = "landed"
    NOT_LANDED = "not_landed"
    OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"


@dataclass(frozen=True)
class ProbeObservation:
    """One probe's answer, with the material it was based on."""

    verdict: ProbeVerdict
    evidence: Mapping[str, object] = field(default_factory=dict)
    reason: str = ""


@runtime_checkable
class SettlementProbe(Protocol):
    """The smallest interface that can answer "did my effect land?" (§23).

    One method. It receives the durable attempt record — the only thing the Runtime knows about the
    effect — and returns an *observation*. It is deliberately not a method on `ToolAdapter`: a tool
    that never needs reconciliation should not grow a probe for symmetry, and a probe is not an
    effect (it does not go through the Broker, does not need authorization, and cannot be started).

    **Nothing here is authority.** A probe observes the world; Core decides what the observation
    means for the task. The Runtime's use of it is confined to settling its own attempt.
    """

    def probe(self, record: AttemptRecord) -> ProbeObservation: ...


class ProbeRegistry:
    """Which tools declare a probe. Fail-closed: an absent probe is `None`, never a default.

    A default probe would be the "looks safe" guess §21 forbids — and it would be a probe whose
    `OUTCOME_UNKNOWN` answer is indistinguishable from a tool that has no probe at all. Keeping the
    two apart is what lets recovery say *"the policy permits a probe and there is none"* rather than
    *"the probe could not decide"*.
    """

    def __init__(self, probes: Mapping[str, SettlementProbe] | None = None) -> None:
        self._probes: dict[str, SettlementProbe] = dict(probes or {})

    def register(self, tool_id: str, probe: SettlementProbe) -> None:
        if tool_id in self._probes:
            raise ValueError(f"a probe for {tool_id!r} is already registered")
        self._probes[tool_id] = probe

    def for_tool(self, tool_id: str) -> SettlementProbe | None:
        return self._probes.get(tool_id)

    def declared_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._probes))

    def __len__(self) -> int:
        return len(self._probes)


@dataclass(frozen=True)
class SettlementOutcome:
    """A conclusion the Runtime may record **about its own attempt**. Never about the task."""

    attempt_id: str
    outcome: str
    reason: str
    probe_evidence: Mapping[str, object] = field(default_factory=dict)

    @property
    def known(self) -> bool:
        return self.outcome in (SETTLEMENT_APPLIED, SETTLEMENT_NOT_APPLIED)


def interpret_probe(record: AttemptRecord, observation: ProbeObservation) -> SettlementOutcome:
    """Turn a probe observation into a settlement. Core's `interpret_probe`, mirrored.

    The undecided case is the important one, and it stays undecided: Core's rule is that a probe which
    could not decide escalates to a human, and *"retrying on an undecided probe would be exactly the
    guess this module exists to forbid."* §22 says the same thing from the other side: `UNKNOWN`
    remains `UNKNOWN` until something settles it, and a probe that cannot settle it has not.
    """
    if observation.verdict is ProbeVerdict.LANDED:
        return SettlementOutcome(
            attempt_id=record.attempt_id,
            outcome=SETTLEMENT_APPLIED,
            reason="probe observed the effect",
            probe_evidence=dict(observation.evidence),
        )
    if observation.verdict is ProbeVerdict.NOT_LANDED:
        return SettlementOutcome(
            attempt_id=record.attempt_id,
            outcome=SETTLEMENT_NOT_APPLIED,
            reason="probe observed the absence of the effect",
            probe_evidence=dict(observation.evidence),
        )
    return SettlementOutcome(
        attempt_id=record.attempt_id,
        outcome=SETTLEMENT_OUTCOME_UNKNOWN,
        reason=(
            "the probe could not decide, so neither answer is available"
            + (f" ({observation.reason})" if observation.reason else "")
        ),
        probe_evidence=dict(observation.evidence),
    )


def undecided_outcome(record: AttemptRecord, *, reason: str) -> SettlementOutcome:
    """The settlement for an attempt the policy will not decide: `OUTCOME_UNKNOWN`, loudly (§22/§49).

    Not `FAILED`, not `CANCELLED`, not `DONE` — §49 forbids all three conversions, and the reason
    names the specific effect rather than being a generic refusal.
    """
    return SettlementOutcome(
        attempt_id=record.attempt_id,
        outcome=SETTLEMENT_OUTCOME_UNKNOWN,
        reason=reason,
    )

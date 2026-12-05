"""R2.1 — the effect-class vocabulary, MIRRORED from Core (not forked, not imported).

The owner's §9:

    "Effect class is a property of the ToolAdapter/tool registration, not of model output.
     Research/current Core already has settlement classes. Re-read the current Core definitions
     READ ONLY. Do not invent a competing taxonomy if Core already owns one. Runtime may mirror a
     pinned vocabulary for the Guest boundary. If vocabulary mismatch exists: STOP, write
     interface proposal. Do not silently fork it."

**Core already owns this taxonomy, and the mirror is deliberate.** Measured READ ONLY at
`project-0010-Veritas` HEAD `69689ca` (`src/veritas/settlement.py`; re-read at R5.0 and found
byte-identical to the R2 pin, which had named `a91facc` — see
`docs/r5/R5.0-HEAD-CURRENCY-CORE-REREAD-AND-BACKEND-DECISION.md` §3.1, and re-pinned here):

    class EffectClass(str, Enum):
        PURE_READ / RECONCILABLE_WRITE / IDEMPOTENT_COMMAND / NON_IDEMPOTENT_COMMAND / UNKNOWN

    class RecoveryPolicy(str, Enum):
        RETRY_SAFE / RECONCILE_BY_HASH / RECONCILE_BY_PROBE / NO_AUTO_RETRY / REQUIRE_HUMAN

    POLICY_BY_EFFECT: Mapping[EffectClass, RecoveryPolicy]

The member names below are **identical** to Core's, and `PINNED_EFFECT_CLASSES` /
`PINNED_RECOVERY_POLICIES` are the frozen lists a structural control compares against. A rename
here is a build failure, not a silent divergence.

**Why mirror rather than import.** Two reasons, both load-bearing:

1. **Core is READ ONLY and is not a Runtime dependency.** The Runtime must be testable with Core
   absent — that is the whole point of the contract seam (`R0.5-ABI-3`). A Runtime that imports
   Core's settlement module acquires a dependency that makes "Core untouched" unverifiable and
   couples the Guest to the implementer of the Host.
2. **The mirror is a *declared* mirror.** It carries `CORE_PIN` and `CORE_SOURCE` so a reader can
   check it, and the frozen lists make drift mechanical. An import would hide the coupling; a
   declared mirror displays it.

**What R2 does NOT take from Core.** Core's `settlement.py` also contains the crash matrix
(`CrashPoint`, `decide_after_crash`, `crashed_before_execution`) and the probe interpreter. Those
are **R5's** (§47). R2 mirrors the *class* and the *policy name* — enough to prove the semantics
are representable — and nothing else.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Mapping, Optional, TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover - import cycle guard, resolved only for type checkers
    # `provenance` imports `EffectClass` from this module, so it cannot be imported at runtime
    # load here. `grade_effect` imports it lazily (inside the body) instead.
    from .provenance import ProvenanceSeal, UpgradeSuggestion

#: The Core commit this vocabulary was read from, and the file it lives in. Recorded so the
#: mirror is checkable rather than merely asserted. Re-pinned at R5.0: the vocabulary was
#: byte-identical at Core HEAD `69689ca`, so the R2 pin (`a91facc`) was stale rather than wrong.
CORE_PIN: str = "69689ca"
CORE_SOURCE: str = "src/veritas/settlement.py"


class EffectClass(str, Enum):
    """Mirror of Core's `EffectClass`. **Member names must equal Core's exactly.**

    Core's own words for why five classes: *"The class decides the recovery policy."* And for why
    the tool's coarse `read`/`write`/`command` cannot do this job: *"`run_command` covers
    `git status` and `npm publish`. One is free to repeat; the other must never be repeated by a
    machine."*
    """

    PURE_READ = "PURE_READ"
    RECONCILABLE_WRITE = "RECONCILABLE_WRITE"
    IDEMPOTENT_COMMAND = "IDEMPOTENT_COMMAND"
    NON_IDEMPOTENT_COMMAND = "NON_IDEMPOTENT_COMMAND"
    UNKNOWN = "UNKNOWN"


class RecoveryPolicy(str, Enum):
    """Mirror of Core's `RecoveryPolicy`. **Member names must equal Core's exactly.**"""

    RETRY_SAFE = "retry_safe"
    RECONCILE_BY_HASH = "reconcile_by_hash"
    RECONCILE_BY_PROBE = "reconcile_by_probe"
    NO_AUTO_RETRY = "no_auto_retry"
    REQUIRE_HUMAN = "require_human"


#: Mirror of Core's `POLICY_BY_EFFECT`. One policy per class, total.
POLICY_BY_EFFECT: Mapping[EffectClass, RecoveryPolicy] = {
    EffectClass.PURE_READ: RecoveryPolicy.RETRY_SAFE,
    EffectClass.RECONCILABLE_WRITE: RecoveryPolicy.RECONCILE_BY_HASH,
    EffectClass.IDEMPOTENT_COMMAND: RecoveryPolicy.RECONCILE_BY_PROBE,
    EffectClass.NON_IDEMPOTENT_COMMAND: RecoveryPolicy.NO_AUTO_RETRY,
    EffectClass.UNKNOWN: RecoveryPolicy.REQUIRE_HUMAN,
}

#: The **permission** axis, mirroring Core's `TOOL_KIND_*` literals. This is deliberately a
#: SEPARATE vocabulary from `EffectClass` (§18). Core's module docstring states the distinction:
#: read/write/command is *"the right granularity for authorisation and too coarse for recovery"*.
#:
#: A structural control in `tests/structural/test_permission_axis_is_not_effect_axis.py` asserts
#: that no value is shared between the two enums, so one cannot be passed where the other is
#: expected.
class PermissionClass(str, Enum):
    """The **authorization** granularity. Not an effect class, and not interchangeable with one."""

    READ = "read"
    WRITE = "write"
    COMMAND = "command"


#: The frozen name lists. A structural control compares the enums against these, so a divergence
#: from the pinned Core vocabulary fails the build.
PINNED_EFFECT_CLASSES: tuple[str, ...] = (
    "PURE_READ",
    "RECONCILABLE_WRITE",
    "IDEMPOTENT_COMMAND",
    "NON_IDEMPOTENT_COMMAND",
    "UNKNOWN",
)

PINNED_RECOVERY_POLICIES: tuple[str, ...] = (
    "retry_safe",
    "reconcile_by_hash",
    "reconcile_by_probe",
    "no_auto_retry",
    "require_human",
)

PINNED_PERMISSION_CLASSES: tuple[str, ...] = ("read", "write", "command")


def policy_for(effect_class: EffectClass) -> RecoveryPolicy:
    """The policy a class names. Mirrors Core's `policy_for`.

    Total over `EffectClass`, so there is no default and no `UNKNOWN` class of falls-through:
    every class names exactly one policy, and the mapping is the vocabulary.
    """
    return POLICY_BY_EFFECT[effect_class]


def replay_permitted(effect_class: EffectClass) -> bool:
    """May an attempt of this class be **automatically** replayed after an UNKNOWN outcome?

    Mirrors Core's `assert_replay_allowed` verdict without mirroring its crash machinery. Core's
    rule, quoted: *"a non-idempotent command may already have happened and may need its effect
    only once; replaying it is the harm, so the settlement becomes OUTCOME_UNKNOWN"*, and
    *"nothing was declared about this effect, so no machine may decide it"*.

    **`False` is the answer for everything except `PURE_READ`.** That asymmetry is the point: the
    conservative direction is the default, and only a read is free to repeat. §19: *"If an attempt
    becomes UNKNOWN: do not retry unless the effect class explicitly allows replay."*

    The function is deliberately boolean **here** and the *enforcement* is a refusal elsewhere
    (`ActionAttempt.require_replay_allowed`). Core raises rather than returning a bool, on the
    grounds that *"a recovery branch cannot ignore the answer by forgetting to check a boolean"* —
    which is why R2's one call site is a guarded method and not a bare `if`.
    """
    return policy_for(effect_class) is RecoveryPolicy.RETRY_SAFE


# ======================================================================================
# R9 Mechanism B — the provenance-aware *grading* entry point (additive, R2-compatible)
# ======================================================================================
#
# **This is an additive extension. It changes nothing above this line.** The five `EffectClass`
# members, the recovery-policy mapping, `PINNED_*`, `policy_for` and `replay_permitted` are
# untouched. Existing callers that import this module continue to import the same names with the
# same signatures; the structural control
# `tests/structural/test_permission_axis_is_not_effect_axis.py` re-pins all of it and must stay
# green.
#
# What R9 Mechanism B needs is a single place where a *declared* effect class meets the
# *provenance* of the arguments on this call, so that a suggestion can be filed. That place is
# `grade_effect` below. It exists so the Runtime can record "an untrusted-sourced IDEMPOTENT
# command *would be* NON_IDEMPOTENT" **without acting on it** — the upgrade is Core's authority
# (constitution C4 / D3: effect grading and settlement classes are Core-owned).


@dataclass(frozen=True)
class GradedEffect:
    """The declared effect class, plus an *optional* upgrade suggestion. **Never a re-grade.**

    `effect_class` is the value the tool registration declared, and it is *unchanged* by this
    grading: an untrusted-sourced `IDEMPOTENT_COMMAND` still reads as `IDEMPOTENT_COMMAND` here.
    `upgrade_suggestion` is present only when the argument chain's provenance warrants a Core-side
    re-grade; it is a proposal object, and the Runtime applies nothing.

    The two fields are deliberately separated so a caller cannot read `upgrade_suggestion` and
    mistake it for the class the attempt was actually graded as (C3: Runtime grading is
    non-authoritative; the attempt's recorded class stays the declared one).
    """

    effect_class: EffectClass
    #: Present iff the argument chain carries untrusted tool-returned material on a class whose
    #: repeatability assumes trusted parameters. `None` when provenance says nothing untrusted.
    upgrade_suggestion: Optional["UpgradeSuggestion"] = None


def grade_effect(
    declared_class: EffectClass,
    *,
    provenance_seal: Optional["ProvenanceSeal"] = None,
) -> GradedEffect:
    """Grade a *declared* effect class against its argument-chain provenance.

    **Backward compatible by construction.** This is a **new** function; no existing function's
    signature changed. `provenance_seal` is a keyword-only optional that defaults to `None`, so a
    pre-R9 caller that grades without provenance gets back `GradedEffect(effect_class=<declared>,
    upgrade_suggestion=None)` — indistinguishable in its primary field from the bare declaration.

    The grading here is *suggest-only*. When the seal names an untrusted source on a repeatable
    class, the returned object carries an `upgrade_suggestion` pointing at
    `NON_IDEMPOTENT_COMMAND`; the `effect_class` field itself stays exactly `declared_class`.
    The Runtime does not perform the upgrade (PS-NC2); Core does, when it consumes the seal.
    """
    # Lazy import: `provenance` imports `EffectClass` from this module at load time, so a top-level
    # import here would be a cycle. The cost is one local import per grade, and grading is not a
    # hot path.
    from .provenance import suggest_effect_upgrade

    suggestion = suggest_effect_upgrade(declared_class, provenance_seal)
    return GradedEffect(effect_class=declared_class, upgrade_suggestion=suggestion)

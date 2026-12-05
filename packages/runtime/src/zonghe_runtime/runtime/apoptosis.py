"""R9 Mechanism C — **Mechanism Apoptosis Audit**: the read-only periodic projection that asks
"which registered mechanism has done nothing measurable in the last K runs?".

**What this is.** D11 (`docs/architecture/00-ZONGHE-RUNTIME-CONSTITUTION.md` §D11) requires
every mechanism to carry (a) a named negative control and (b) a named retirement condition.
The R9.0 D11 final audit (`docs/r9/R9-D11-FINAL-AUDIT.md`) classified 44 register entries
against their *static* conditions — but it ran once and asked no periodic question of the
running system. TIANSHU #170 names the missing half: *"72 个 hook 里，有持续效果档案的是
少数"*.

This module is that periodic half. It is a **read-only projection**:

* it reads the authoritative log only through a caller-supplied `log_projection` (the log is
  the sole admissible source for any metric — `Metrics = f(log)`, doc 10 §9);
* it **never** modifies a mechanism, never flips an "active" flag, never retires anything;
* the only thing it *produces* is `RetirementProposal` objects — a queue for an owner to sign,
  not an execution. Retirement remains a governance act (doc 13 §8; D11 owner boundary).

**What this is NOT.**

* Not a fifth semantic trap. The trap set stays closed at T-1..T-4 (doc 13 §3.1, `CG-NC4`).
  This module audits traps; it does not add one.
* Not a TIANSHU-style self-grading sensorium. Doc 15 §4 rejects option C (a six-dimension
  score vector that drives behaviour). We take option B: signals derived from existing state,
  advisory only. A proposal here changes **no** runtime decision.
* Not a Runtime-side score. There is no composite health number, no "mechanism score", and no
  field that could be read as a verdict.

**The self-application (套娃防护).** The audit itself is a mechanism, so D11 applies to it:
its retirement condition is *"K consecutive audit cycles produce zero retirement proposals"*.
If the apoptosis audit has stopped finding anything to retire for K cycles, it has either
succeeded (the system is clean) or atrophied (its projection is broken and sees nothing) — and
those two cases are indistinguishable from inside the audit. That ambiguity is exactly why the
audit does **not** retire itself: it sets `SelfHealth.under_retirement_review = True` and
leaves the decision to the owner. See `SelfHealth` and AP-NC2.

References:
  * D11 — `docs/architecture/00-ZONGHE-RUNTIME-CONSTITUTION.md` §D11 (every mechanism enters
    with a negative control and a retirement condition; DD-NC1).
  * doc 13 §6 — what the trap set refuses (no registerTrap, no scored traps, no DECISION).
  * doc 15 §4 — the Sensorium question: option B (derive from existing state) is adopted;
    option C (self-grading score) is rejected.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .mechanism_registry import MechanismRef, live_mechanisms


# ======================================================================================
# Inputs: the read-only facts the audit measures over.
# ======================================================================================


@dataclass(frozen=True)
class MechanismStats:
    """The per-mechanism facts a caller derives from the authoritative log projection.

    This is an **input**, not a stateful counter. The audit holds no counters of its own:
    `Metrics = f(log)` (doc 10 §9) means every number here must be recomputable from the log,
    and an audit that kept its own counters would be a second store wearing a metric's name.

    Fields:
      * `firing_count` — times the mechanism fired in the past K runs.
      * `accepted_count` — of those firings, how many the Core adopted (vs refused).
      * `rejected_count` — of those firings, how many Core refused.
      * `last_firing_epoch` — the authority epoch of the most recent firing, or `None` when the
        mechanism never fired in the window.
      * `negative_control_triggered` — whether the mechanism's named negative control was still
        able to be tripped during the window. `False` means the safety net no longer bites.
    """

    firing_count: int
    accepted_count: int
    rejected_count: int
    last_firing_epoch: int | None
    negative_control_triggered: bool

    def __post_init__(self) -> None:
        if self.firing_count < 0:
            raise ValueError("firing_count must be >= 0")
        if self.accepted_count < 0 or self.rejected_count < 0:
            raise ValueError("accepted/rejected counts must be >= 0")
        if self.accepted_count + self.rejected_count > self.firing_count:
            raise ValueError(
                "accepted + rejected must not exceed firing_count (unclassified firings are "
                "allowed, but more classified than fired is not)"
            )


#: A mechanism's row is absent from `log_projection` when the projection itself could not
#: measure it. That is `NO_DATA`, and per R9-D11 finding 3 (`NO_DATA != MEASURED_ZERO`) it is
#: **never** a retirement basis. The audit reports it as unmeasured and stays silent.
NO_DATA: str = "NO_DATA"


# ======================================================================================
# Outputs: the report, per-mechanism health, and a retirement *proposal* (not execution).
# ======================================================================================


#: The three measured facts that queue a mechanism as a retirement candidate.
REASON_INERT_NO_FIRING: str = "inert_no_firing"        # firing_count == 0 over K runs
REASON_ZERO_ADOPTION: str = "zero_adoption"            # fired, but 0% adopted by Core
REASON_NC_DEAD: str = "negative_control_dead"          # the named NC can no longer be tripped


@dataclass(frozen=True)
class MechanismHealth:
    """One mechanism's measured state over the K-run window.

    `measured=False` means the log projection had no row for this mechanism — that is
    `NO_DATA`, and `inert_reasons` is empty regardless of the counts (which are then zeros
    carried only for a stable `to_dict()`). The audit refuses to retire on NO_DATA.
    """

    mechanism_id: str
    kind: str
    measured: bool
    firing_count: int
    accepted_count: int
    rejected_count: int
    #: adopted / fired, or `None` when fired==0 (VACUOUS, never rendered as 1.0 — CH-NC1).
    adoption_rate: float | None
    last_firing_epoch: int | None
    negative_control_triggered: bool
    inert_reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "mechanism_id": self.mechanism_id,
            "kind": self.kind,
            "measured": self.measured,
            "firing_count": self.firing_count,
            "accepted_count": self.accepted_count,
            "rejected_count": self.rejected_count,
            "adoption_rate": self.adoption_rate,
            "last_firing_epoch": self.last_firing_epoch,
            "negative_control_triggered": self.negative_control_triggered,
            "inert_reasons": list(self.inert_reasons),
        }


@dataclass(frozen=True)
class RetirementProposal:
    """A proposal that mechanism `mechanism_id` should be reviewed for retirement.

    This object **changes nothing**. It is the queue entry an owner signs (or rejects) at the
    governance gate. The audit structurally cannot retire: there is no field here that points
    back at the mechanism's lifecycle, and the audit function takes no mutable registry.
    """

    mechanism_id: str
    kind: str
    reasons: tuple[str, ...]
    #: The measured evidence, carried verbatim so the owner does not have to re-derive it.
    firing_count: int
    adoption_rate: float | None
    negative_control_triggered: bool
    #: Which named negative control and named retirement condition this proposal acts on.
    negative_control_ref: str
    retirement_condition_ref: str

    def to_dict(self) -> dict[str, object]:
        return {
            "mechanism_id": self.mechanism_id,
            "kind": self.kind,
            "reasons": list(self.reasons),
            "firing_count": self.firing_count,
            "adoption_rate": self.adoption_rate,
            "negative_control_triggered": self.negative_control_triggered,
            "negative_control_ref": self.negative_control_ref,
            "retirement_condition_ref": self.retirement_condition_ref,
        }


@dataclass(frozen=True)
class SelfHealth:
    """The audit's own D11 status — the recursion guard.

    The audit is itself a mechanism, so it carries a retirement condition: *K consecutive audit
    cycles that produce **zero** retirement proposals*. When that holds, the audit sets
    `under_retirement_review = True`. It does **not** retire itself — a self-retiring auditor
    would be a self-grading sensorium (doc 15 §4, rejected option C). It reports the fact and
    waits for an owner, exactly as it does for every other mechanism.

    `consecutive_empty_proposal_cycles` is the carried counter: the audit is a pure function,
    so the counter lives in the *previous* report's `SelfHealth` and is advanced here.
    """

    consecutive_empty_proposal_cycles: int
    under_retirement_review: bool
    K: int

    def to_dict(self) -> dict[str, object]:
        return {
            "consecutive_empty_proposal_cycles": self.consecutive_empty_proposal_cycles,
            "under_retirement_review": self.under_retirement_review,
            "K": self.K,
        }


@dataclass(frozen=True)
class MechanismHealthReport:
    """The whole read-only projection for one audit cycle.

    `entries` covers every live (non-placeholder) registered mechanism. `proposals` is the
    retirement queue — empty when nothing tripped. `self_health` is the audit's own D11 row.
    """

    window_runs: int
    entries: tuple[MechanismHealth, ...]
    proposals: tuple[RetirementProposal, ...]
    self_health: SelfHealth

    def to_dict(self) -> dict[str, object]:
        return {
            "window_runs": self.window_runs,
            "entries": [e.to_dict() for e in self.entries],
            "proposals": [p.to_dict() for p in self.proposals],
            "self_health": self.self_health.to_dict(),
        }


# ======================================================================================
# The audit — a pure, read-only function.
# ======================================================================================


def _health_for(ref: MechanismRef, stats: MechanismStats | None) -> MechanismHealth:
    """Derive one mechanism's health row. Pure: no mutation, no lookup beyond `stats`."""
    if stats is None:
        # NO_DATA: the projection had no row. Not measured, not retired, not inert — just
        # unmeasured. R9-D11 finding 3 forbids treating this as measured-zero.
        return MechanismHealth(
            mechanism_id=ref.mechanism_id,
            kind=ref.kind,
            measured=False,
            firing_count=0,
            accepted_count=0,
            rejected_count=0,
            adoption_rate=None,
            last_firing_epoch=None,
            negative_control_triggered=False,
            inert_reasons=(),
        )

    # Adoption rate over a fired denominator. If it never fired, the ratio is VACUOUS —
    # never 1.0 and never 0.0 (CH-NC1 / Core I16).
    if stats.firing_count == 0:
        adoption_rate: float | None = None
    else:
        adoption_rate = stats.accepted_count / stats.firing_count

    reasons: list[str] = []
    if stats.firing_count == 0:
        reasons.append(REASON_INERT_NO_FIRING)
    elif stats.accepted_count == 0:
        # It fired, but Core adopted nothing. (fired>0, accepted==0 => adoption_rate 0.0,
        # which is MEASURED here — it is not a VACUOUS ratio, the denominator is non-zero.)
        reasons.append(REASON_ZERO_ADOPTION)
    if not stats.negative_control_triggered:
        reasons.append(REASON_NC_DEAD)

    return MechanismHealth(
        mechanism_id=ref.mechanism_id,
        kind=ref.kind,
        measured=True,
        firing_count=stats.firing_count,
        accepted_count=stats.accepted_count,
        rejected_count=stats.rejected_count,
        adoption_rate=adoption_rate,
        last_firing_epoch=stats.last_firing_epoch,
        negative_control_triggered=stats.negative_control_triggered,
        inert_reasons=tuple(reasons),
    )


def audit(
    previous_self_health: SelfHealth | None,
    registry: tuple[MechanismRef, ...],
    log_projection: dict[str, MechanismStats],
    K: int,
) -> MechanismHealthReport:
    """Run one read-only apoptosis audit cycle.

    Parameters:
      * `previous_self_health` — the `SelfHealth` from the previous cycle, or `None` on the
        first cycle. It carries the consecutive-empty-cycle counter forward; the audit itself
        is stateless.
      * `registry` — the closed list of mechanisms to audit. Placeholders are **skipped** here
        by `live_mechanisms()`; passing the raw `REGISTERED_MECHANISMS` is correct.
      * `log_projection` — `{mechanism_id: MechanismStats}` derived by the caller from the
        authoritative log over the past K runs. Absence of a key means NO_DATA (not measured).
      * `K` — the window size (past K runs) and, simultaneously, the self-application
        threshold: K consecutive empty-proposal cycles put the audit itself under review.

    Returns a frozen `MechanismHealthReport`. This function:
      * does not mutate `registry`, `log_projection`, or any mechanism's lifecycle state;
      * does not retire anything — it only queues `RetirementProposal` objects;
      * does not add traps, gates, or score any mechanism.
    """
    if K <= 0:
        raise ValueError("K must be a positive window size")

    live = tuple(m for m in registry if not m.placeholder)

    entries: list[MechanismHealth] = []
    proposals: list[RetirementProposal] = []
    for ref in live:
        stats = log_projection.get(ref.mechanism_id)
        health = _health_for(ref, stats)
        entries.append(health)
        if health.inert_reasons:
            proposals.append(
                RetirementProposal(
                    mechanism_id=ref.mechanism_id,
                    kind=ref.kind,
                    reasons=health.inert_reasons,
                    firing_count=health.firing_count,
                    adoption_rate=health.adoption_rate,
                    negative_control_triggered=health.negative_control_triggered,
                    negative_control_ref=ref.negative_control_ref,
                    retirement_condition_ref=ref.retirement_condition_ref,
                )
            )

    # -- the audit's own D11 row (套娃防护) -------------------------------------------
    # Zero proposals this cycle => the counter carried from `previous_self_health` increments;
    # a non-empty proposal queue resets it to zero. The audit never retires itself; it only
    # reports when K consecutive empty cycles have accumulated.
    prior = previous_self_health.consecutive_empty_proposal_cycles if previous_self_health else 0
    if proposals:
        consecutive = 0
    else:
        consecutive = prior + 1
    self_health = SelfHealth(
        consecutive_empty_proposal_cycles=consecutive,
        under_retirement_review=(consecutive >= K),
        K=K,
    )

    return MechanismHealthReport(
        window_runs=K,
        entries=tuple(entries),
        proposals=tuple(proposals),
        self_health=self_health,
    )

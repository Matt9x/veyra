"""R1.2 — the Frontier: a **derived, non-writable** view that is the scheduler's input.

Implements `04-RUNTIME-STATE-AND-EVENTS.md` §1 (the four obligations) and
`02-ZONGHE-RUNTIME-TARGET-ARCHITECTURE.md` §26.1 (the progress relation).

The owner's §8 ruling is the specification:

    "Frontier is: DERIVED, NON-WRITABLE AS AUTHORITY. It is reconstructed from Runtime
     execution facts + Core projection. Do NOT build a mutable frontier.json / current_truth
     / current_authority store. The Frontier may contain scheduling terms such as unproven
     criteria, open verification obligations, inadmissible evidence identifiers,
     failed/unavailable gates, pending human requirements, unsettled Runtime work — but only
     where the signed ABI exposes them. Do not invent Core facts."

**Four obligations, from §1, each mechanically enforceable:**

1. *Recomputable* — `derive_frontier(log, core_view)` is a pure function. Delete the frontier
   and recompute: identical.
2. *Attributed* — every Core-sourced term carries the `authority_epoch` and `core_build` it
   came from. An unattributed term would be the Runtime's opinion wearing Core's clothes.
3. *Non-authoritative by type* — a `FrontierTerm` is always a **deficit**: something missing,
   owed, unknown or unsettled. There is no `satisfied` state and no verdict field, so "the
   criterion is proven" is not expressible here. That is how "verification-conditioned
   scheduling" avoids becoming a second verifier.
4. *Cheap to invalidate* — derived wholesale from the log + a fresh Core view, never patched.

**"Do not invent Core facts."** This is enforced by `FrontierTermKind`: every kind is either a
*Core-sourced* class (filled only from `CoreFactView`) or a *Runtime-local* class (filled only
from the log). A kind may not be filled from the wrong source, and the source is a field on the
term, not an assumption.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Iterable

from ..abi import AuthorityProjection, CoreFactView, RuntimeEventKind
from .durability import AttemptRecord
from .log import ExecutionLog

# ======================================================================================
# Terms: what a frontier is made of
# ======================================================================================


class TermSource(str, Enum):
    """Where a term's value came from. Recorded per term, never assumed per kind."""

    CORE = "CORE"
    RUNTIME = "RUNTIME"


class FrontierTermKind(str, Enum):
    """The scheduling terms the owner's §8 ruling names — and no others.

    **The split is the design.** Core-sourced kinds may only be populated from a
    `CoreFactView`; Runtime-local kinds may only be populated from the log. A kind that could
    be filled either way would be a place where the Runtime could invent a Core fact.
    """

    # -- Core-sourced: these are facts Core stated, and the Runtime only relays them -------
    UNPROVEN_CRITERION = "UNPROVEN_CRITERION"
    OPEN_OBLIGATION = "OPEN_OBLIGATION"
    INADMISSIBLE_EVIDENCE = "INADMISSIBLE_EVIDENCE"
    UNAVAILABLE_GATE = "UNAVAILABLE_GATE"
    PENDING_HUMAN_REQUIREMENT = "PENDING_HUMAN_REQUIREMENT"
    #: R3 — a gate that ran and objected. Proposed under §11 step 3 (see
    #: `docs/r3/R3-ABI-PROPOSAL-FAILED-GATE.md`), and the only R3 addition to this enum.
    #:
    #: It exists because no existing field reaches `REPAIR` for a failed gate: an unproven
    #: criterion drives EXECUTE, and the only other route to REPAIR is INADMISSIBLE_EVIDENCE,
    #: which would repair a failed gate *as if* its proof had been refused — conflating §27
    #: with §29. It does NOT exist to prevent PROPOSE_FINISH; the kinds above already do that.
    FAILED_GATE = "FAILED_GATE"

    # -- Runtime-local: facts about the Runtime's own unsettled work ----------------------
    # The owner's §8 named this "unsettled Runtime work". It is Runtime-local on purpose: the
    # Runtime knows what it proposed and has not had settled; it does NOT know whether that
    # work will prove anything. Keeping it a separate kind is what stops the Runtime from
    # filing its own work under Core's obligation list.
    UNSETTLED_RUNTIME_WORK = "UNSETTLED_RUNTIME_WORK"


#: Which source may fill which kind. The table that prevents invented Core facts.
KIND_SOURCE: dict[FrontierTermKind, TermSource] = {
    FrontierTermKind.UNPROVEN_CRITERION: TermSource.CORE,
    FrontierTermKind.OPEN_OBLIGATION: TermSource.CORE,
    FrontierTermKind.INADMISSIBLE_EVIDENCE: TermSource.CORE,
    FrontierTermKind.UNAVAILABLE_GATE: TermSource.CORE,
    FrontierTermKind.PENDING_HUMAN_REQUIREMENT: TermSource.CORE,
    FrontierTermKind.FAILED_GATE: TermSource.CORE,
    FrontierTermKind.UNSETTLED_RUNTIME_WORK: TermSource.RUNTIME,
}


class FrontierTermState(str, Enum):
    """A term's state is always 'not yet resolved'. There is no `SATISFIED`.

    Note what is absent, because it is the whole point: no `PROVEN`, no `PASSED`, no
    `COMPLETE`. A frontier term can be **resolved** (it left the frontier because Core stopped
    reporting it) but never **satisfied by the Runtime**. The distinction is why this type
    cannot become a second verdict.
    """

    OPEN = "OPEN"
    #: The Runtime did work that *may* bear on this term, but has not been told the outcome.
    AWAITING_VERIFICATION = "AWAITING_VERIFICATION"
    #: The term's value could not be established. `UNKNOWN ≠ absent` (Core's OUTCOME_UNKNOWN
    #: discipline, applied to the frontier).
    UNRESOLVED = "UNRESOLVED"


@dataclass(frozen=True)
class FrontierTerm:
    """One deficit. Attributed to its source, and never carrying a verdict.

    `authority_epoch` is required on Core-sourced terms and must be `None` on Runtime-local
    ones — so a term cannot claim an authority it does not have.
    """

    kind: FrontierTermKind
    source: TermSource
    key: str
    detail: str = ""
    state: FrontierTermState = FrontierTermState.OPEN
    #: The epoch this term was read under. Required for CORE, forbidden for RUNTIME.
    authority_epoch: int | None = None
    core_build: str | None = None

    def __post_init__(self) -> None:
        expected = KIND_SOURCE[self.kind]
        if self.source is not expected:
            raise ValueError(
                f"{self.kind.value} is a {expected.value}-sourced term; it cannot be filled "
                f"from {self.source.value} (a Core fact must not be invented, and a Runtime "
                f"fact must not be dressed as Core's)"
            )
        if self.source is TermSource.CORE and self.authority_epoch is None:
            raise ValueError(
                f"{self.kind.value} came from Core and must carry the authority_epoch it was "
                f"read under; an unattributed Core term is unverifiable"
            )
        if self.source is TermSource.RUNTIME and self.authority_epoch is not None:
            raise ValueError(
                f"{self.kind.value} is Runtime-local and must not claim an authority_epoch"
            )

    @property
    def identity(self) -> tuple[str, str]:
        """Stable identity for progress comparison: `(kind, key)`."""
        return (self.kind.value, self.key)


@dataclass(frozen=True)
class Frontier:
    """The derived frontier. A value, not a store.

    There is no `add`, no `remove`, no `set_state`. A frontier is produced by
    `derive_frontier` and is replaced wholesale when anything changes (obligation 4: cheap to
    invalidate, and a patched frontier drifts).
    """

    run_id: str
    terms: tuple[FrontierTerm, ...]
    #: The epoch the whole view was derived under. When this differs from a term's, the term is
    #: stale and the frontier's consumer must know (`AuthorityDriftDetected`).
    derived_under_authority_epoch: int
    #: Set when Core projections were UNAVAILABLE. A non-empty value means the frontier is
    #: *incomplete*, and incompleteness must never read as emptiness.
    unavailable_projections: tuple[str, ...] = ()

    def by_kind(self, kind: FrontierTermKind) -> tuple[FrontierTerm, ...]:
        return tuple(t for t in self.terms if t.kind is kind)

    def keys(self) -> frozenset[tuple[str, str]]:
        return frozenset(t.identity for t in self.terms)

    def state_of(self, identity: tuple[str, str]) -> FrontierTermState | None:
        for t in self.terms:
            if t.identity == identity:
                return t.state
        return None

    @property
    def is_complete_view(self) -> bool:
        """False when any projection was unavailable. A consumer must not treat this as empty."""
        return not self.unavailable_projections

    def describe(self) -> str:
        parts = [f"{t.kind.value}:{t.key}[{t.state.value}]" for t in self.terms]
        extra = (
            f" UNAVAILABLE={list(self.unavailable_projections)}"
            if self.unavailable_projections
            else ""
        )
        return " ".join(parts) + extra


# ======================================================================================
# Derivation: the pure function
# ======================================================================================


def derive_frontier(
    *,
    log: ExecutionLog,
    core_view: CoreFactView | None,
    authority: AuthorityProjection | None,
    authoritative_epoch: int,
    unavailable_projections: Iterable[str] = (),
    unsettled_attempts: Iterable[AttemptRecord] = (),
) -> Frontier:
    """`frontier = F(log, core_feedback, core_authority_view)` — §1 obligation 1.

    Pure: same inputs, same output; no state read or written. Tests assert this by deriving
    twice and comparing, and by deriving from a *fresh* log that was rebuilt from the same
    events.

    **Core facts come only from `core_view`.** The Runtime does not infer an unproven criterion
    from its own log; it relays what Core said. When `core_view is None` (Core unavailable), the
    frontier has no Core-sourced terms **and** records the projection as unavailable — so the
    scheduler can tell "nothing is owed" from "we could not ask".

    **This function is the canonical author of Frontier completeness (D2, repaired in R8.4).**
    A caller reports *what it could not read* by passing `core_view=None`; it does not also name
    the unavailable projection, and the two authoring sites that used to do so (the loop's
    `_read_frontier` and `recovery.recover`) no longer do. The field is normalised here — stable,
    order-preserving, de-duplicated — so the same facts cannot produce two different Frontiers
    depending on which caller assembled the list.

    That distinction is Core invariant I12 / `VACUOUS_PASS` applied to the frontier, and it is
    the single most important behaviour in this module.
    """
    terms: list[FrontierTerm] = []
    unavailable = list(unavailable_projections)

    # -- Core-sourced terms (relayed, never inferred) -----------------------------------
    if core_view is not None:
        for cid in core_view.unproven_criteria:
            terms.append(
                FrontierTerm(
                    kind=FrontierTermKind.UNPROVEN_CRITERION,
                    source=TermSource.CORE,
                    key=cid,
                    state=FrontierTermState.OPEN,
                    authority_epoch=authoritative_epoch,
                    core_build=None,
                )
            )
        for oid in core_view.open_obligations:
            terms.append(
                FrontierTerm(
                    kind=FrontierTermKind.OPEN_OBLIGATION,
                    source=TermSource.CORE,
                    key=oid,
                    state=FrontierTermState.OPEN,
                    authority_epoch=authoritative_epoch,
                )
            )
        for eid in core_view.inadmissible_evidence_ids:
            terms.append(
                FrontierTerm(
                    kind=FrontierTermKind.INADMISSIBLE_EVIDENCE,
                    source=TermSource.CORE,
                    key=eid,
                    state=FrontierTermState.OPEN,
                    authority_epoch=authoritative_epoch,
                )
            )
        for gid in core_view.unavailable_gates:
            terms.append(
                FrontierTerm(
                    kind=FrontierTermKind.UNAVAILABLE_GATE,
                    source=TermSource.CORE,
                    key=gid,
                    # An unavailable gate is a DEFICIT, not a pass (Core I12). It is never
                    # recorded as satisfied, and it never leaves the frontier by silence.
                    state=FrontierTermState.UNRESOLVED,
                    authority_epoch=authoritative_epoch,
                )
            )
        for hid in core_view.pending_human_requirements:
            terms.append(
                FrontierTerm(
                    kind=FrontierTermKind.PENDING_HUMAN_REQUIREMENT,
                    source=TermSource.CORE,
                    key=hid,
                    state=FrontierTermState.OPEN,
                    authority_epoch=authoritative_epoch,
                )
            )
        for gid in core_view.failed_gates:
            terms.append(
                FrontierTerm(
                    kind=FrontierTermKind.FAILED_GATE,
                    source=TermSource.CORE,
                    key=gid,
                    # A failed gate is a DEFICIT the Runtime may act on but may never clear.
                    # OPEN, not RESOLVED: it leaves the frontier when Core stops reporting it,
                    # never when a tool succeeds, never because a diff looks right (§27).
                    state=FrontierTermState.OPEN,
                    authority_epoch=authoritative_epoch,
                )
            )
    else:
        unavailable.append("OBLIGATIONS")

    # -- Runtime-local terms (from the log; these describe unsettled work, not truth) ----
    # An action the Runtime proposed but whose outcome is not yet known is *unsettled work*.
    # Note it is marked AWAITING_VERIFICATION, never "evidence of success".
    proposed: dict[str, int] = {}
    settled: set[str] = set()
    for chained in log:
        e = chained.entry
        if e.kind is RuntimeEventKind.ACTION_PROPOSED and e.core_event_id:
            proposed[e.core_event_id] = chained.entry.authority_epoch
        elif e.kind is RuntimeEventKind.FINISH_PROPOSED and e.core_event_id:
            settled.add(e.core_event_id)

    for invocation_id, epoch in proposed.items():
        if invocation_id in settled:
            continue
        terms.append(
            FrontierTerm(
                kind=FrontierTermKind.UNSETTLED_RUNTIME_WORK,
                source=TermSource.RUNTIME,
                key=f"unsettled:{invocation_id}",
                detail=f"composed under epoch {epoch}",
                state=FrontierTermState.AWAITING_VERIFICATION,
            )
        )

    # -- R5: the *effect* this line was always about ---------------------------------------
    # §18/§19 — the missing producer. An attempt with a durable `STARTED` and no terminal record is
    # work the Runtime dispatched and has not settled, which is precisely what
    # `UNSETTLED_RUNTIME_WORK` names. The producer above reads *observations submitted to Core*;
    # this one reads *effects the Runtime may have caused*, and the two are different facts that
    # happen to share a kind because both are Runtime-origin unsettled work.
    #
    # The terms are typed records, never derived from a `detail` string (§18: "Do NOT manufacture it
    # from prose"): `AttemptRecord` is a projection over the entries' typed `AttemptRef`.
    for record in unsettled_attempts:
        terms.append(
            FrontierTerm(
                kind=FrontierTermKind.UNSETTLED_RUNTIME_WORK,
                source=TermSource.RUNTIME,
                key=f"unsettled-attempt:{record.attempt_id}",
                detail=(
                    f"tool={record.tool_id} effect_class={record.effect_class.value} "
                    f"started_seq={record.started_seq} authority_epoch={record.authority_epoch}"
                ),
                state=FrontierTermState.AWAITING_VERIFICATION,
                # No `authority_epoch` field here: `FrontierTerm.__post_init__` refuses one on a
                # Runtime-local term, and it is right to. The epoch the attempt was *dispatched*
                # under is a fact about the attempt, not a claim that this term came from Core, so
                # it belongs in the detail (where it is) rather than in the Core-origin field — and
                # recovery re-reads the *current* epoch anyway (§26: a pre-crash authorisation does
                # not survive).
            )
        )

    # **D2 (found by R8.3, repaired in R8.4) — this is the canonical completeness author, and the
    # list is normalised here so every caller gets the same defensible answer.**
    #
    # Two sites used to append `"OBLIGATIONS"` for one unavailable projection — the caller when
    # `view()` answered unavailable, and this function when `core_view is None` — so the field read
    # `("OBLIGATIONS", "OBLIGATIONS")` and the duplicate reached the durable log verbatim
    # (`unavailable=OBLIGATIONS,OBLIGATIONS`). The owners are now distinct: a caller *reports what
    # it could not read* by passing `core_view=None`, and this function decides what the Frontier's
    # completeness field says.
    #
    # The normalisation is deliberately not a mechanism: no second store, no ordering authority, no
    # new field. First occurrence wins and order is preserved, so a caller that names several
    # projections sees exactly those names, once each, in the order it gave them — and the
    # single-projection case yields `("OBLIGATIONS",)` exactly once. Sorting was the old rule and it
    # is *not* order-preserving; it is replaced rather than joined, because two orderings of one
    # field would be two owners of it.
    unavailable_projections_out: list[str] = []
    for name in unavailable:
        if name not in unavailable_projections_out:
            unavailable_projections_out.append(name)

    # Deterministic order: identity-sorted. A frontier whose iteration order depends on
    # dict insertion order would make byte-comparison of two derivations unreliable.
    terms.sort(key=lambda t: (t.kind.value, t.key))

    return Frontier(
        run_id=log.run_id,
        terms=tuple(terms),
        derived_under_authority_epoch=authoritative_epoch,
        unavailable_projections=tuple(unavailable_projections_out),
    )


# ======================================================================================
# The progress relation (§26.1) — relational, never numeric
# ======================================================================================


class Transition(str, Enum):
    """The three ways a transition can be progress, plus churn. Never a boolean, never a score."""

    DISCOVERED = "DISCOVERED"
    RESOLVED = "RESOLVED"
    RECLASSIFIED = "RECLASSIFIED"
    CHURN = "CHURN"


def classify_transition(previous: Frontier, nxt: Frontier, *, duplicated_keys: frozenset[tuple[str, str]] = frozenset()) -> Transition:
    """The signed progress relation, implemented.

    ```
    progress(prev, next) :=
         exists t in next :  t not in prev AND not_duplicate(t)          # DISCOVERED
      or exists t in prev :  t in next AND state(t,next) != state(t,prev) # RESOLVED | RECLASSIFIED

    not_progress(prev, next) :=
         next keys superset prev keys
         AND every prev term has the same state
         AND new terms are duplicates                                     # CHURN
    ```

    **A transition that increases the number of terms is progress** when the increase is a
    discovery. That is the behaviour R0's withdrawn "deficit monotonicity" got wrong: a growing
    frontier is a working run, and only churn is a failing one.

    The relation is a *classification of a transition*, not a measurement of either state. That
    is what keeps it a relation rather than a score.
    """
    prev_keys = previous.keys()
    next_keys = nxt.keys()

    discovered = {
        k for k in next_keys - prev_keys if k not in duplicated_keys
    }
    if discovered:
        return Transition.DISCOVERED

    for k in prev_keys & next_keys:
        if previous.state_of(k) != nxt.state_of(k):
            # A state change is RESOLVED when it moves toward the fixed point (a term becomes
            # resolvable) and RECLASSIFIED otherwise. In R1 every terms-already-open state
            # change is a reclassification, because the Runtime cannot itself resolve a term —
            # resolution happens when the term leaves the frontier, by Core no longer
            # reporting it.
            return Transition.RECLASSIFIED

    if prev_keys <= next_keys:
        return Transition.CHURN

    # Terms left the frontier without new terms appearing: resolution by Core.
    if prev_keys - next_keys:
        return Transition.RESOLVED

    return Transition.CHURN


def is_progress(t: Transition) -> bool:
    """`CHURN` is the only transition that is not progress."""
    return t is not Transition.CHURN

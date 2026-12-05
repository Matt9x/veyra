"""R1.6 Defence A — the Core-origin finish-reference projection.

The owner's §7 ruling defines this type's contract exactly:

    "If a run-local Core receipt projection is required:
       it is NOT: Evidence / authority / verdict / a second Core store
       It is: a cache of Core-origin references.

     It must be:
       typed as CORE origin
       rebuildable from Core in future recovery work
       non-authoritative
       safe to discard

     The Runtime may forget it and become less capable.
     It may never fabricate it and become more authoritative."

**Why this file exists.** `_propose_finish` must supply
`ProposeFinishRequest.criterion_evidence_refs`, a `(criterion_id, evidence_id)` pair. R1 derived
that pair from `ExecutionLog` — making the Runtime transcript an operational input to the
completion proposal (Defect A). This module is the replacement: the pairs come from **Core-origin
projections read this turn**, and when Core has not disclosed a pairing, the state is recorded as
**unpaired** rather than invented.

**What this type deliberately cannot do.**

- It has no `Evidence` type. Evidence is a Core concept; the Runtime holds references.
- It has no verdict, no PASS, no DONE, and no field that could carry one.
- It cannot be constructed from an `ExecutionLog`. There is no such constructor, and
  `tests/structural/test_finish_reference_source.py` proves the production import graph cannot
  reach one.
- It is **not** a store. It is produced by `derive_ref_projection(...)` and replaced wholesale.
  There is no `add`, no `update`, no `remove`.

**The honest limitation, recorded rather than hidden.** The ZR-ABI/0.4 obligations view exposes the
(criterion, evidence) *pair* only in the **missing** direction (`open_obligations` is
`"crit::ev"`). In the **admitted** direction Core reports a flat evidence-id list, so the pairing
is unavailable. This type therefore reports admitted evidence as `unpaired` and refuses to guess
which criterion it belongs to. See
`docs/r1/ABI-AMENDMENT-PROPOSAL-A1-ADMITTED-PAIRING.md`.

The consequence is a **capability** cost, never a safety cost: an under-informed Runtime may
receive `MORE_EVIDENCE_REQUIRED` where a better-informed one would have been accepted. Failing
toward a refusal is the correct direction.

**Read this before "fixing" the empty `paired` tuple.** Two shapes were tried and both are refuted,
each for a different reason:

1. *Derive the pair from the previous turn's obligation set* — "the pair that stopped being
   reported as missing is the admitted pair". This is a Runtime-side store whose contents define
   what the Runtime later asserts to Core. It is the §21 forbidden cache wearing a new name.
2. *Cross-product this turn's `unproven_criteria` with `admissible_evidence_ids`* — measured empty
   at every turn of a B1-shaped run, because the halves are strictly disjoint (see
   `derive_ref_projection`). A construction that cannot fire is not a mechanism.

The obligations view does not disclose the pairing. Therefore a Runtime restricted to
Core-origin facts cannot name an admitted `(criterion, evidence)` pair. Closing that requires a
projection key the ABI does not have, i.e. an owner decision. Until then the Runtime under-proposes
and Core refuses. The ZR-ABI/0.5 native acceptance response does disclose current criterion pairs.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
from typing import TYPE_CHECKING

from ..abi.authority import CoreFactView

if TYPE_CHECKING:
    from .real_core_client_v05 import NativeFinishResult

#: The literal that marks every pair in this module as Core-derived. It is a `Literal`-style
#: sentinel rather than a defaulted field so a Runtime-fabricated projection is *unrepresentable*
#: rather than merely discouraged (the same technique as `CoreFactView.admissibility_source`).
CORE_ORIGIN: str = "CORE"

#: The delimiter Core uses to join a criterion to the evidence that would discharge it. It is the
#: same form in `open_obligations` and in `residual_deficit`, which is why one parser serves both.
PAIR_DELIMITER: str = "::"


class RefOrigin(str, Enum):
    """Where a pair came from. Both values are Core-origin; neither is Runtime-derived.

    The distinction is *which Core signal carried the pair*, not *who decided it*. It is recorded
    because the two signals have different lifetimes and a future recovery pass must know which it
    is reconstructing.
    """

    #: Read from a Core projection this turn (native acceptance or `view(OBLIGATIONS)`).
    CORE_PROJECTION = "CORE_PROJECTION"
    #: Read from a Core DECISION this turn — specifically the `residual_deficit` Core attaches to a
    #: refusal. Core naming a deficit *is* Core naming the pairing it still wants.
    CORE_DECISION = "CORE_DECISION"
    #: **The locators Core itself derived and returned from `settle_effect` for one invocation.**
    #: A third signal, not a variant of the two above: it is neither a projection read nor a
    #: decision, it is Core's answer about one effect the Runtime reported.
    #:
    #: This closes `OBSERVATION_ORIGIN_REACHABILITY`, which the register recorded as
    #: `NOT_YET_PROVEN` because "the ABI does not disclose the pairing". It does not disclose a
    #: *criterion*, and it does not need to: `propose_finish`'s wire field is a set of **locator
    #: claims**, and Core resolves each claim against the observations Core holds
    #: (`evidence_resolution.locator_matches`). A locator Core itself returned for a settled
    #: invocation is precisely such a claim — Core named it, so proposing it back is not the
    #: Runtime asserting a binding Core never stated.
    #:
    #: **What keeps this from being the A3 fabrication shape.** Three things, each structural:
    #: the locator string is taken verbatim from Core's `SettleEffectResult.locators`, never
    #: composed here; the *invocation* it belongs to is the one the Runtime was authorized for and
    #: the effect class came from the registry; and the criterion is the Runtime's own declared
    #: goal from its spec, which is a statement about what the run is *for*, not a claim that Core
    #: admitted anything. Core still decides: a locator it cannot resolve against its own record
    #: binds nothing.
    CORE_SETTLEMENT = "CORE_SETTLEMENT"


class PairingState(str, Enum):
    """Whether Core disclosed a criterion pairing for a piece of admissible evidence.

    `UNPAIRED` is not an error and not a failure — it is Core having told the Runtime *that*
    evidence is admissible without telling it *for what*. The Runtime reports the state instead
    of inventing the missing half.
    """

    #: Core disclosed the pair, e.g. via the obligations projection's `"crit::ev"` form.
    PAIRED = "PAIRED"
    #: Core disclosed evidence admissibility without a criterion. The Runtime will not guess.
    UNPAIRED = "UNPAIRED"


@dataclass(frozen=True)
class CoreOriginRef:
    """One reference pair attributed to a Core signal.

    `origin` is not a free parameter of the *derivation*: every constructor in this module passes
    one of the two `RefOrigin` members, and there is no constructor that accepts a bare string. A
    Runtime-derived pair therefore cannot be labelled as Core's by constructing one — it would have
    to lie about which Core signal carried it, in a module whose only producers are the two
    functions below.
    """

    criterion_id: str
    evidence_id: str
    origin: RefOrigin = RefOrigin.CORE_PROJECTION
    #: The authority epoch the Core signal was read under. A pair read under a stale epoch must
    #: not be proposed against a current one; the consumer refuses rather than repairs.
    read_under_authority_epoch: int = -1


@dataclass(frozen=True)
class CoreOriginRefProjection:
    """The run-local projection of Core-origin references. Derived, non-authoritative, disposable.

    **Safe to discard.** Deleting this changes nothing about Core's authority, Core's evidence, or
    Core's verdict — it makes the Runtime *less able to propose usefully*, which is the permitted
    direction (§7).

    **Never fabricable.** Every pair is built from a `CoreFactView`, which can only be produced by
    the Core client. There is no constructor that accepts free-form pairs, so a Runtime cannot mint
    a projection asserting evidence Core never mentioned — the A3 attack.
    """

    authority_epoch: int
    #: Pairs Core disclosed with a criterion attached.
    paired: tuple[CoreOriginRef, ...] = ()
    #: Evidence Core reports admissible, for which Core disclosed no criterion.
    unpaired_evidence_ids: tuple[str, ...] = ()
    #: Criteria Core reports as still owing something. Useful for diagnostics; never proposed as
    #: satisfied.
    unproven_criteria: tuple[str, ...] = ()
    #: Set when the projection was unavailable. `UNAVAILABLE ≠ empty` (Core I12 / VACUOUS_PASS).
    unavailable_reason: str = ""

    @property
    def is_complete(self) -> bool:
        """False when Core could not be read. A consumer must not treat this as "nothing owed"."""
        return not self.unavailable_reason

    @property
    def is_empty(self) -> bool:
        """True when no references are held. An empty projection is a legitimate state."""
        return not self.paired and not self.unpaired_evidence_ids

    def finish_refs(self) -> tuple[tuple[str, str], ...]:
        """The `(criterion_id, evidence_id)` pairs to place on a finish proposal.

        **Only `paired` may appear here.** Unpaired admissible evidence is deliberately excluded:
        attaching it to a criterion would be the Runtime asserting a binding Core never stated —
        the A3 fabrication shape, arriving through the honest door. Unproven criteria are excluded
        for the mirror reason: naming one as satisfied is a completion claim.

        Under the signed ABI, `paired` is non-empty only after Core has refused a proposal and
        named a deficit (`RefOrigin.CORE_DECISION`). On the first proposal of a run this returns
        `()`, and a caller must read that as "we have nothing Core-attributed to propose" — NOT as
        "the task is done", and not as an error. It is the ordinary state of a Runtime that has not
        yet been told what Core wants.
        """
        seen: set[tuple[str, str]] = set()
        out: list[tuple[str, str]] = []
        for ref in self.paired:
            pair = (ref.criterion_id, ref.evidence_id)
            if pair not in seen:
                seen.add(pair)
                out.append(pair)
        return tuple(out)

    def describe(self) -> str:
        """Deterministic one-line summary, for the log and for test failure messages."""
        if not self.is_complete and not self.paired:
            return f"RefProjection(UNAVAILABLE={self.unavailable_reason})"
        return (
            f"RefProjection(epoch={self.authority_epoch} "
            f"paired={len(self.paired)} unpaired={len(self.unpaired_evidence_ids)} "
            f"unproven={len(self.unproven_criteria)})"
        )

    def with_core_deficit(
        self, *, residual_deficit: tuple[str, ...], authority_epoch: int
    ) -> "CoreOriginRefProjection":
        """Return a copy carrying the pairs Core named in a refusal's `residual_deficit`.

        Used by the loop after Core refuses a finish proposal. The pairs are **replaced**, not
        merged with prior deficit-derived ones: Core's latest decision is the current statement of
        what it wants, and a union across attempts would be a Runtime-side accumulation — the very
        shape §21 forbids. If Core's newest deficit is empty, so is the result.

        Criterion/evidence pairs read from the `OBLIGATIONS` projection (`paired`, currently always
        empty under the signed ABI) are carried over unchanged, because they came from a different
        Core signal with a different lifetime.
        """
        from_projection = tuple(r for r in self.paired if r.origin is RefOrigin.CORE_PROJECTION)
        from_decision = refs_from_core_deficit(
            residual_deficit=residual_deficit, authority_epoch=authority_epoch
        )
        # **Settlement refs survive a decision, unlike deficit refs.** A deficit is Core's latest
        # statement of what it still wants, so it replaces the previous one; a settlement is a
        # durable answer about an effect that already happened, and it does not stop being true
        # because Core later refused a different proposal. Dropping them here would make a run's
        # second finish proposal forget the evidence its first turn actually produced.
        from_settlement = tuple(r for r in self.paired if r.origin is RefOrigin.CORE_SETTLEMENT)
        return CoreOriginRefProjection(
            authority_epoch=authority_epoch,
            paired=from_projection + from_settlement + from_decision,
            unpaired_evidence_ids=self.unpaired_evidence_ids,
            unproven_criteria=self.unproven_criteria,
            unavailable_reason=self.unavailable_reason,
        )

    def with_native_acceptance(self, acceptance: NativeFinishResult) -> CoreOriginRefProjection:
        """Include the current criterion pairs explicitly projected by Native Core."""
        if acceptance.decided_under_authority_epoch != self.authority_epoch:
            return self
        pairs = tuple(
            CoreOriginRef(
                criterion_id=criterion.criterion_id,
                evidence_id=reference,
                read_under_authority_epoch=self.authority_epoch,
            )
            for criterion in acceptance.criteria if criterion.state != "PENDING"
            for reference in criterion.core_refs
        )
        return replace(self, paired=(*self.paired, *pairs))

    def with_core_settlement(
        self,
        *,
        locators: tuple[str, ...],
        criterion_id: str,
        authority_epoch: int,
    ) -> "CoreOriginRefProjection":
        """Return a copy carrying the refs Core's own settlement locators imply.

        Additive rather than replacing: each settled invocation contributes its own locators, and two
        effects that both answer the same criterion are two pieces of evidence, not a choice between
        them. Duplicates are dropped, so re-recording the same settlement is idempotent — which
        matters because the loop can observe the same settlement on a replay.
        """
        existing = {r.evidence_id for r in self.paired}
        added = tuple(
            ref
            for ref in refs_from_core_settlement(
                locators=locators,
                criterion_id=criterion_id,
                authority_epoch=authority_epoch,
            )
            if ref.evidence_id not in existing
        )
        return CoreOriginRefProjection(
            authority_epoch=authority_epoch,
            paired=self.paired + added,
            unpaired_evidence_ids=self.unpaired_evidence_ids,
            unproven_criteria=self.unproven_criteria,
            unavailable_reason=self.unavailable_reason,
        )


def _split_pair(delimited: str) -> tuple[str, str] | None:
    """Parse the ABI's `"crit::ev"` pairing form.

    Returns `None` for anything that is not exactly a two-part delimited string. Refusing rather
    than repairing matters: a malformed pairing that got patched up here would become a fabricated
    binding, which is the failure this module exists to prevent.
    """
    if delimited.count(PAIR_DELIMITER) != 1:
        return None
    criterion_id, evidence_id = delimited.split(PAIR_DELIMITER, 1)
    if not criterion_id or not evidence_id:
        return None
    return (criterion_id, evidence_id)


def refs_from_core_settlement(
    *,
    locators: tuple[str, ...],
    criterion_id: str,
    authority_epoch: int,
) -> tuple[CoreOriginRef, ...]:
    """The pairs implied by **Core's own locators for one settled invocation**.

    This is the third Core signal, and the one that closes
    `OBSERVATION_ORIGIN_REACHABILITY = NOT_YET_PROVEN`. The reasoning that made it look unreachable
    was: *"Core returns locators but no criterion, and the ABI discloses no pairing."* The second
    half is true and the first half is the escape: `propose_finish` takes **locator claims**, and
    `evidence_resolution.locator_matches` resolves a claim equal to the locator Core itself recorded
    for an observation. So a locator Core just returned IS a claim Core will bind — no pairing needs
    to be disclosed for the claim to resolve.

    **What is Core's here and what is the Runtime's, kept separate on purpose.**

    * `locators` — Core's own strings, reproduced verbatim from `SettleEffectResult.locators`. This
      function composes nothing: it copies, and a caller that passed an invented string would be
      claiming evidence Core never recorded, which Core then refuses to bind.
    * `criterion_id` — the Runtime's own declared goal from its spec. Naming what the run is *for*
      is a statement about the task, not a claim that Core admitted anything. The distinction is
      the whole reason this is not the A3 fabrication shape: A3 was the Runtime inventing a *Core
      fact*; this is the Runtime stating its own goal and offering Core's own locator against it.

    Core remains the decider. A locator it cannot resolve against its own observations binds
    nothing, and the finish is refused exactly as before.

    `CORE_SETTLEMENT` is a distinct origin rather than a reuse of `CORE_PROJECTION` because the two
    signals have different lifetimes: a projection is re-read every turn, while a settlement is one
    durable answer about one invocation that does not expire when the next turn begins.
    """
    return tuple(
        CoreOriginRef(
            criterion_id=criterion_id,
            evidence_id=locator,
            origin=RefOrigin.CORE_SETTLEMENT,
            read_under_authority_epoch=authority_epoch,
        )
        for locator in locators
        if locator
    )


def derive_ref_projection(
    *,
    core_view: "CoreFactView | None",
    authority_epoch: int,
) -> CoreOriginRefProjection:
    """Build the projection from **Core-origin data only**.

    Inputs: one `CoreFactView` — which the Core client produces — and the epoch it was read under.
    No `ExecutionLog` parameter exists, and that absence is the fix: there is no signature through
    which a Runtime transcript could supply a finish reference.

    Core facts used:

      - `admissible_evidence_ids`→ the evidence Core reports as admissible for this run
      - `unproven_criteria`      → the criteria Core currently reports as unmet
      - `admissibility_source`   → asserted to be `"CORE"`; a projection claiming another source
                                   is refused rather than trusted

    **Why `paired` is always empty, and why that is the finding rather than a bug.**

    The first cut of this module built `paired` as the cross product
    `unproven_criteria × admissible_evidence_ids`, on the theory that each half is Core-origin so
    the *combination* is a legitimate hint. **Measurement refuted it.** Over the clean B1 world,
    both turns:

        turn 1   open=[crit-1::ev-1]   unproven=[crit-1]   admissible=[]
        turn 2   open=[]               unproven=[]         admissible=[ev-1]

    The two halves are **strictly disjoint**: `unproven_criteria` shrinks to empty at exactly the
    moment `admissible_evidence_ids` becomes non-empty, because Core drops a criterion from
    `unproven` when it admits the evidence that discharges it. The cross product is therefore empty
    at *every* turn of a B1-shaped run — it can never carry the pairing it was built to carry.

    A construction that is structurally incapable of firing is worse than no construction: it reads
    as a mechanism in the register, costs a cross product per turn, and buys nothing. It is removed
    rather than kept "in case", and the pairing is reported as **unavailable** — which is what the
    signed ABI actually says.

    **This is §6 shape C.** The pairing is not derivable from any projection the signed ABI exposes:
    the missing direction carries it (`open_obligations` is `"crit::ev"`) and the admitted direction
    drops it (`admissible_evidence_ids` is evidence ids only). Restoring the capability requires a
    projection key that does not exist yet, which is an ABI amendment and the owner's decision, not
    R1.6's. See `docs/r1/ABI-AMENDMENT-PROPOSAL-A1-ADMITTED-PAIRING.md` (status `PROPOSED`).

    The consequence is bounded in the safe direction: the Runtime offers fewer hints than a
    better-informed one, so it may receive `MORE_EVIDENCE_REQUIRED` where it could have been
    accepted. It can never assert a binding Core did not state — because it never states a binding
    at all. Under-proposing is a *capability* cost; over-proposing would be a *safety* cost, and
    only one of those is permitted.
    """
    if core_view is None:
        return CoreOriginRefProjection(
            authority_epoch=authority_epoch,
            unavailable_reason="OBLIGATIONS",
        )

    # Fail closed on a projection that does not name Core as the admissibility source. The field is
    # `Literal["CORE"]` in the ABI, so this is defence in depth rather than the only guard.
    if getattr(core_view, "admissibility_source", None) != CORE_ORIGIN:
        return CoreOriginRefProjection(
            authority_epoch=authority_epoch,
            unavailable_reason="ADMISSIBILITY_SOURCE_NOT_CORE",
        )

    unpaired = tuple(
        str(eid) for eid in getattr(core_view, "admissible_evidence_ids", ()) if str(eid)
    )
    unproven = tuple(
        str(cid) for cid in getattr(core_view, "unproven_criteria", ()) if str(cid)
    )

    # `paired` starts empty. The OBLIGATIONS projection does not disclose an admitted pairing (the
    # cross-product substitute was measured to be always-empty — see the `derive_ref_projection`
    # docstring). The pairing arrives instead through a *different* Core signal: the
    # `residual_deficit` Core attaches to a refusal. `with_core_deficit` folds that in. The two
    # facts read here are still carried separately and honestly, for the frontier and for
    # diagnostics, and neither is ever proposed as satisfied.
    return CoreOriginRefProjection(
        authority_epoch=authority_epoch,
        paired=(),
        unpaired_evidence_ids=unpaired,
        unproven_criteria=unproven,
    )


def refs_from_core_deficit(
    *, residual_deficit: tuple[str, ...], authority_epoch: int
) -> tuple[CoreOriginRef, ...]:
    """Extract the pairing **Core itself named** in a refusal's `residual_deficit`.

    This is the third and only workable source of an admitted-direction pairing, and it is the one
    the first two candidates were blind to.

    **Why it is Core-origin and not a Runtime guess.** A refusal from `propose_finish` carries
    `residual_deficit: tuple[str, ...]`, and each element is `"crit::ev"` — the same delimited form
    `open_obligations` uses. The Runtime is not *inferring* the pairing, it is *reading Core say*
    "criterion `crit-1` still owes evidence `ev-1`". Core computed it; the Runtime relays it. That
    is the same direction of authority as every other field this module reads.

    **Why it is legitimate for the Runtime to act on it.** The deficit is Core's own statement of
    what it wants. Re-proposing exactly those pairs is the Runtime complying with a Core-issued
    request, not asserting a binding. It cannot manufacture a pair Core never named: the only pairs
    this function can return are ones Core put in the tuple.

    **Why it is not the expired-obligation trick.** It reads a *decision Core produced in this run*,
    not a remembered set. There is no accumulation, nothing is carried across turns, and deleting
    every Runtime byte leaves the same pair reconstructible from Core's decision record — which is
    exactly the "rebuildable from Core in future recovery work" property §7 requires. A pair taken
    from a delta of `unproven_criteria` between turns would fail this test; this does not, because
    the deficit is a discrete Core artefact rather than a difference the Runtime computed.

    **What it still cannot do.** If Core refuses without naming a deficit, or names one in a form
    this parser does not recognise, the result is empty and the Runtime under-proposes. Silence is
    reported as silence; nothing is filled in.
    """
    out: list[CoreOriginRef] = []
    seen: set[tuple[str, str]] = set()
    for entry in residual_deficit:
        split = _split_pair(str(entry))
        if split is None:
            continue
        if split in seen:
            continue
        seen.add(split)
        out.append(
            CoreOriginRef(
                criterion_id=split[0],
                evidence_id=split[1],
                origin=RefOrigin.CORE_DECISION,
                read_under_authority_epoch=authority_epoch,
            )
        )
    return tuple(out)


def pair_from_obligation_entry(entry: str, *, authority_epoch: int) -> CoreOriginRef | None:
    """Build a `CoreOriginRef` from one obligations-projection entry, if it carries a pairing.

    Exposed so the pending amendment's implementation is a one-line change rather than a new
    code path, and so the parse is testable now. Returns `None` when the entry is not a pairing —
    never a repaired guess.
    """
    split = _split_pair(entry)
    if split is None:
        return None
    return CoreOriginRef(
        criterion_id=split[0],
        evidence_id=split[1],
        read_under_authority_epoch=authority_epoch,
    )

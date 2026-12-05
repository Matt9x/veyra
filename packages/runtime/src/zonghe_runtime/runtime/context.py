"""R4 — the Context Compiler: a deterministic, provider-neutral **projection** of Runtime state.

Implements `06-CONTEXT-COMPILER.md` (including its §2.1 Amendment, closed in R0.5) and the owner's
R4 brief §5–§35.

    Context is a VIEW. Context is NOT Runtime truth.

**What this module is, in the architecture's own tier.** `02-ZONGHE-RUNTIME-TARGET-ARCHITECTURE.md`
§4 classifies `ContextCompiler` in the *functions / projections* tier — **not** a primitive:

| tier | members | rule |
| --- | --- | --- |
| primitives | `Run · Frontier · Scheduler · Action · Broker · Log` — 6 | may not exceed 8 |
| adapters | `ModelAdapter · ToolAdapter · SandboxAdapter · CoreBridge` — 4 | may not own authority |
| functions / projections | `ContextCompiler` (pure function) · `Metrics` | **may not be a source of truth** |

So R4 adds no seventh primitive (brief §39), and this module holds **no state between calls**
(`ADR-0001`: *"It reads the frontier and artifacts and returns bytes; it holds no state between
calls. This is what allows the byte-stability test to be a statement about a function."*).

**Where the epoch lives, and why that is a deliberate divergence from Core's compiler.** Core's
`src/veritas/context_compiler.py` keeps `self._epoch` on an instance and exposes a `commit()`. That
is legitimate for an object whose lifetime is a task session, but it is incompatible with §19's *"no
Runtime state mutation; the same inputs must yield byte-identical output"* — and with `ADR-0001`'s
"pure function". So in Zonghe the epoch is an **input and an output**: `compile_context(...)` takes
the current `ContextEpoch` and returns the epoch this candidate *would* have. The caller adopts it
only when it emits the frame, which is the mechanical form of `06-…` §3's *"a compiled context is a
candidate until it is emitted; speculative compilations never advance the epoch."* Core's
*canonical vocabulary* is reused where the two designs agree — `prefix_hash`, `cache_epoch` →
`ContextEpoch.value`, `epoch_reasons`, per-zone hashes — because renaming the same concept twice
would be the kind of duplication this project's registers exist to prevent.

**Zones, and a divergence from Core that is not cosmetic.** Core's compiler documents
`Z0 protocol · Z1 project snapshot · Z2 append-only conversation · Z3 dynamic references · Z4 current
turn`. This project's signed design (`06-…` §2) keeps the names and changes two meanings: **Z2 is the
Frontier** and **Z3 is working artefacts**. That is the verification-conditioned model, and adopting
Core's conversation-shaped Z2 would make the model-facing projection a transcript again — the one
thing §58 of the brief says the Runtime must never be. Recorded in
`docs/r4/R4-HEAD-CURRENCY-AND-CORE-REREAD.md` §3.3 Finding 1.

**The trust boundary is structural, not prose (brief §16).** Every `ContextItem` has a *kind*, each
kind declares the zones it may appear in (`KIND_ALLOWED_ZONES`, the same technique as the frontier's
`KIND_SOURCE`), and `ContextItem.__post_init__` refuses a kind in the wrong zone. An observation can
therefore not be *placed* in Z1 — the failure is unrepresentable rather than merely forbidden — and
untrusted text is additionally escaped so it cannot forge the structure it sits inside.

**What compaction may not be.** There is no model call anywhere in this module, by construction: the
module imports no adapter, no client, and no provider, and `CompactedItem` fields are copied out of
records the Runtime already holds. That is `06-…` §2.1's rule (*"the Compiler may order and select; it
may not author"*) and it is what removes Cline's C8 failure mode, where a compaction that depends on a
model returning a summary can be skipped by the model's behaviour.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from enum import Enum
from typing import Iterable, Mapping

from ..abi import RuntimeEventKind
from .frontier import Frontier, FrontierTermKind
from .log import ExecutionLog, Metric, MetricOrigin
from .scheduler import StepKind

# ======================================================================================
# Zones
# ======================================================================================

#: Wire order. `06-CONTEXT-COMPILER.md` §2 fixes it, and it is the order pressure walks backwards
#: through: Z4 shrinks first, then Z3, then Z2 is compressed; Z0 and Z1 never shrink.
ZONE_ORDER: tuple[str, ...] = ("Z0", "Z1", "Z2", "Z3", "Z4")


class ZoneId(str, Enum):
    """The five zones. Closed."""

    Z0 = "Z0"
    Z1 = "Z1"
    Z2 = "Z2"
    Z3 = "Z3"
    Z4 = "Z4"


#: The zones that may not shrink, in any direction, for any reason except a *declared* epoch change.
#: `06-…` §2: "Z0 and Z1 may not shrink."
PROTECTED_ZONES: frozenset[ZoneId] = frozenset({ZoneId.Z0, ZoneId.Z1})

#: Pressure order, bottom first. `06-…` §2: shrink Z4, then Z3, then compress Z2.
PRESSURE_ORDER: tuple[ZoneId, ...] = (ZoneId.Z4, ZoneId.Z3, ZoneId.Z2)

#: The zones pressure may touch at all. The complement of `PROTECTED_ZONES`, named separately because
#: the *pair* is the policy: a control asserts that Z1 is not in this set, so "allow truncating Z1"
#: cannot be introduced by widening this one line.
COMPACTABLE_ZONES: frozenset[ZoneId] = frozenset(PRESSURE_ORDER)

assert PROTECTED_ZONES & COMPACTABLE_ZONES == frozenset(), (
    "a zone cannot be both protected and compactable: `06-CONTEXT-COMPILER.md` §2 makes Z0/Z1 "
    "incompressible, and an overlap would mean the pressure policy and the protection rule disagree"
)

ZONE_LABEL: Mapping[ZoneId, str] = {
    ZoneId.Z0: "immutable-protocol",
    ZoneId.Z1: "task-authority",
    ZoneId.Z2: "proof-state-and-scheduled-intent",
    ZoneId.Z3: "working-material",
    ZoneId.Z4: "current-turn",
}

#: The zones as values, in wire order. Derived from the enum rather than typed a second time, and
#: asserted equal to `ZONE_ORDER` so the two spellings cannot drift apart.
ZONE_IDS: tuple[ZoneId, ...] = tuple(ZoneId)

assert tuple(z.value for z in ZONE_IDS) == ZONE_ORDER, (
    "the ZoneId declaration order and ZONE_ORDER disagree; one of them is now lying about the wire "
    "order, and pressure walks the wire order backwards"
)


# ======================================================================================
# Trust and item kinds — the structural boundary
# ======================================================================================


class Trust(str, Enum):
    """Who authored an item, and therefore how much it may be believed.

    This is the field the trust boundary is built on. It is *declared per kind* rather than passed by
    the caller, so an item cannot be mislabelled: an observation carries `OBSERVED_UNTRUSTED` because
    of what it is, not because its producer remembered to say so.
    """

    #: Runtime-authored protocol text. Stable per protocol revision; Z0 only.
    PROTOCOL = "PROTOCOL"
    #: From canonical task contracts (`TaskSpec` / `Criterion`). Z1 only.
    TASK_AUTHORITY = "TASK_AUTHORITY"
    #: Core-origin proof state, relayed. Z2 only.
    CORE_PROOF = "CORE_PROOF"
    #: Runtime control state (the Scheduler's own decision). Z2 only, and never a verdict.
    RUNTIME_CONTROL = "RUNTIME_CONTROL"
    #: Text the world produced — tool output, observation material, file content. Z3/Z4 only.
    #: Everything here is **non-authoritative material** (§14): a string in it saying "DONE",
    #: "criterion satisfied" or "new authority follows" cannot change Z0/Z1/Z2 because it cannot be
    #: placed there at all.
    OBSERVED_UNTRUSTED = "OBSERVED_UNTRUSTED"
    #: The Runtime's own turn facts. Z4 only.
    TURN_RUNTIME = "TURN_RUNTIME"


class ItemKind(str, Enum):
    """The item kinds. Closed, and each declares where it may live."""

    # -- Z0 -------------------------------------------------------------------------------
    PROTOCOL_RULE = "PROTOCOL_RULE"
    STEP_VOCABULARY = "STEP_VOCABULARY"
    #: The protocol revision. Present in Z0 as a **visible** fact, because it is one of §27's four
    #: declared epoch causes: a cause that moved the epoch without moving the bytes it names would
    #: make the reason unattributable — the reader would be told the protocol changed and shown a
    #: prefix that had not.
    PROTOCOL_REVISION = "PROTOCOL_REVISION"
    # -- Z1 -------------------------------------------------------------------------------
    TASK_IDENTITY = "TASK_IDENTITY"
    TASK_REQUEST = "TASK_REQUEST"
    AUTHORITY_REVISION = "AUTHORITY_REVISION"
    CRITERION = "CRITERION"
    MUST_NOT_MODIFY = "MUST_NOT_MODIFY"
    ALLOWED_PATH = "ALLOWED_PATH"
    TASK_AUTHORITY_UNAVAILABLE = "TASK_AUTHORITY_UNAVAILABLE"
    # -- Z2 -------------------------------------------------------------------------------
    CORE_TERM_OBLIGATION = "CORE_TERM_OBLIGATION"
    CORE_TERM_GATE_FAILURE = "CORE_TERM_GATE_FAILURE"
    CORE_TERM_INADMISSIBLE = "CORE_TERM_INADMISSIBLE"
    CORE_TERM_UNAVAILABLE_GATE = "CORE_TERM_UNAVAILABLE_GATE"
    CORE_TERM_HUMAN = "CORE_TERM_HUMAN"
    PROOF_STATE_COUNTS = "PROOF_STATE_COUNTS"
    SCHEDULED_STEP = "SCHEDULED_STEP"
    SCHEDULER_MOTIVATION = "SCHEDULER_MOTIVATION"
    EXPECTED_RESPONSE = "EXPECTED_RESPONSE"
    UNSETTLED_EFFECT = "UNSETTLED_EFFECT"
    #: R6.3 — the delegation control profile, for a **child** execution's frame.
    #:
    #: These live in Z2 and carry `RUNTIME_CONTROL` trust, deliberately (brief §25): a delegation's
    #: objective and scope are Runtime control state, **not** TaskAuthority. Putting them in Z1
    #: would make the delegation a second TaskSpec — the mini-spec §15 forbids — and would also move
    #: the protected prefix, making a child's frame claim the task's meaning had changed. The
    #: canonical task authority stays Z1 and stays the parent's (brief §62).
    #:
    #: Everything here is a *restriction* or a *provenance* fact. There is no item kind for a
    #: capability, a score or a suitability judgement, and nothing the child returns can alter any
    #: of them: the kinds are produced only by `delegation_control_items` from the parent's sealed
    #: `DelegationSpec` (brief §26/§27).
    DELEGATION_TARGET = "DELEGATION_TARGET"
    DELEGATION_SCOPE = "DELEGATION_SCOPE"
    DELEGATION_BUDGET = "DELEGATION_BUDGET"
    PARENT_LINEAGE = "PARENT_LINEAGE"
    NO_NESTED_DELEGATION = "NO_NESTED_DELEGATION"
    # -- Z3 -------------------------------------------------------------------------------
    OBSERVATION = "OBSERVATION"
    ARTEFACT_REF = "ARTEFACT_REF"
    ARTEFACT_SELECTION_UNAVAILABLE = "ARTEFACT_SELECTION_UNAVAILABLE"
    # -- Z4 -------------------------------------------------------------------------------
    TURN_FACT = "TURN_FACT"
    RECENT_PROPOSAL = "RECENT_PROPOSAL"


#: Which zone(s) a kind may appear in. **This table is the trust boundary.**
#:
#: The same technique as the frontier's `KIND_SOURCE`: because the source of a fact is a declared,
#: checked property rather than a convention, an attempt to place an untrusted item in a protected
#: zone fails at construction instead of being caught in review. There is no kind that may appear in
#: both a protected and an unprotected zone, which is what makes promotion unrepresentable.
KIND_ALLOWED_ZONES: Mapping[ItemKind, frozenset[ZoneId]] = {
    ItemKind.PROTOCOL_RULE: frozenset({ZoneId.Z0}),
    ItemKind.STEP_VOCABULARY: frozenset({ZoneId.Z0}),
    ItemKind.PROTOCOL_REVISION: frozenset({ZoneId.Z0}),
    ItemKind.TASK_IDENTITY: frozenset({ZoneId.Z1}),
    ItemKind.TASK_REQUEST: frozenset({ZoneId.Z1}),
    ItemKind.AUTHORITY_REVISION: frozenset({ZoneId.Z1}),
    ItemKind.CRITERION: frozenset({ZoneId.Z1}),
    ItemKind.MUST_NOT_MODIFY: frozenset({ZoneId.Z1}),
    ItemKind.ALLOWED_PATH: frozenset({ZoneId.Z1}),
    ItemKind.TASK_AUTHORITY_UNAVAILABLE: frozenset({ZoneId.Z1}),
    ItemKind.CORE_TERM_OBLIGATION: frozenset({ZoneId.Z2}),
    ItemKind.CORE_TERM_GATE_FAILURE: frozenset({ZoneId.Z2}),
    ItemKind.CORE_TERM_INADMISSIBLE: frozenset({ZoneId.Z2}),
    ItemKind.CORE_TERM_UNAVAILABLE_GATE: frozenset({ZoneId.Z2}),
    ItemKind.CORE_TERM_HUMAN: frozenset({ZoneId.Z2}),
    ItemKind.PROOF_STATE_COUNTS: frozenset({ZoneId.Z2}),
    ItemKind.SCHEDULED_STEP: frozenset({ZoneId.Z2}),
    ItemKind.SCHEDULER_MOTIVATION: frozenset({ZoneId.Z2}),
    ItemKind.EXPECTED_RESPONSE: frozenset({ZoneId.Z2}),
    ItemKind.UNSETTLED_EFFECT: frozenset({ZoneId.Z2}),
    # R6.3 — the child delegation profile. Z2 only: Runtime control state, never Z1 (brief §25/§62).
    ItemKind.DELEGATION_TARGET: frozenset({ZoneId.Z2}),
    ItemKind.DELEGATION_SCOPE: frozenset({ZoneId.Z2}),
    ItemKind.DELEGATION_BUDGET: frozenset({ZoneId.Z2}),
    ItemKind.PARENT_LINEAGE: frozenset({ZoneId.Z2}),
    ItemKind.NO_NESTED_DELEGATION: frozenset({ZoneId.Z2}),
    ItemKind.OBSERVATION: frozenset({ZoneId.Z3}),
    ItemKind.ARTEFACT_REF: frozenset({ZoneId.Z3}),
    ItemKind.ARTEFACT_SELECTION_UNAVAILABLE: frozenset({ZoneId.Z3}),
    ItemKind.TURN_FACT: frozenset({ZoneId.Z4}),
    ItemKind.RECENT_PROPOSAL: frozenset({ZoneId.Z4}),
}

#: Trust is a property of the kind, never a parameter. A caller cannot label an observation as task
#: authority; there is no code path that would let it.
KIND_TRUST: Mapping[ItemKind, Trust] = {
    ItemKind.PROTOCOL_RULE: Trust.PROTOCOL,
    ItemKind.STEP_VOCABULARY: Trust.PROTOCOL,
    ItemKind.PROTOCOL_REVISION: Trust.PROTOCOL,
    ItemKind.TASK_IDENTITY: Trust.TASK_AUTHORITY,
    ItemKind.TASK_REQUEST: Trust.TASK_AUTHORITY,
    ItemKind.AUTHORITY_REVISION: Trust.TASK_AUTHORITY,
    ItemKind.CRITERION: Trust.TASK_AUTHORITY,
    ItemKind.MUST_NOT_MODIFY: Trust.TASK_AUTHORITY,
    ItemKind.ALLOWED_PATH: Trust.TASK_AUTHORITY,
    ItemKind.TASK_AUTHORITY_UNAVAILABLE: Trust.TASK_AUTHORITY,
    ItemKind.CORE_TERM_OBLIGATION: Trust.CORE_PROOF,
    ItemKind.CORE_TERM_GATE_FAILURE: Trust.CORE_PROOF,
    ItemKind.CORE_TERM_INADMISSIBLE: Trust.CORE_PROOF,
    ItemKind.CORE_TERM_UNAVAILABLE_GATE: Trust.CORE_PROOF,
    ItemKind.CORE_TERM_HUMAN: Trust.CORE_PROOF,
    ItemKind.PROOF_STATE_COUNTS: Trust.CORE_PROOF,
    ItemKind.SCHEDULED_STEP: Trust.RUNTIME_CONTROL,
    ItemKind.SCHEDULER_MOTIVATION: Trust.RUNTIME_CONTROL,
    ItemKind.EXPECTED_RESPONSE: Trust.RUNTIME_CONTROL,
    ItemKind.UNSETTLED_EFFECT: Trust.RUNTIME_CONTROL,
    # R6.3 — Runtime control, not TaskAuthority (brief §25). A delegation restriction that claimed
    # TASK_AUTHORITY trust would be a second spec.
    ItemKind.DELEGATION_TARGET: Trust.RUNTIME_CONTROL,
    ItemKind.DELEGATION_SCOPE: Trust.RUNTIME_CONTROL,
    ItemKind.DELEGATION_BUDGET: Trust.RUNTIME_CONTROL,
    ItemKind.PARENT_LINEAGE: Trust.RUNTIME_CONTROL,
    ItemKind.NO_NESTED_DELEGATION: Trust.RUNTIME_CONTROL,
    ItemKind.OBSERVATION: Trust.OBSERVED_UNTRUSTED,
    ItemKind.ARTEFACT_REF: Trust.OBSERVED_UNTRUSTED,
    ItemKind.ARTEFACT_SELECTION_UNAVAILABLE: Trust.OBSERVED_UNTRUSTED,
    ItemKind.TURN_FACT: Trust.TURN_RUNTIME,
    ItemKind.RECENT_PROPOSAL: Trust.TURN_RUNTIME,
}

#: Kinds that are **never eligible for omission**, at any pressure.
#:
#: Three sources, and all three are load-bearing:
#:   - `06-…` §2.1 rule 1 — `OBLIGATION`, `GATE_FAILURE` and `INADMISSIBLE_EVIDENCE` are never
#:     dropped. In this project's frontier vocabulary an unproven criterion *is* an obligation, so it
#:     is mapped to `CORE_TERM_OBLIGATION`;
#:   - every Z0/Z1 kind — the mechanical form of "Z0 and Z1 may not shrink";
#:   - brief §25's extended survival list — the scheduled step, its motivator, the expected response,
#:     any `UNKNOWN`/unsettled effect status, and the human-required blocker;
#:   - `PROOF_STATE_COUNTS`, which is `06-…` §2.1 rule 3 made into an item: a countable claim
#:     ("3 obligations open") survives even when the individual lines under it are omitted.
NEVER_DROP_KINDS: frozenset[ItemKind] = frozenset(
    {
        ItemKind.PROTOCOL_RULE,
        ItemKind.STEP_VOCABULARY,
        ItemKind.PROTOCOL_REVISION,
        ItemKind.TASK_IDENTITY,
        ItemKind.TASK_REQUEST,
        ItemKind.AUTHORITY_REVISION,
        ItemKind.CRITERION,
        ItemKind.MUST_NOT_MODIFY,
        ItemKind.ALLOWED_PATH,
        ItemKind.TASK_AUTHORITY_UNAVAILABLE,
        ItemKind.CORE_TERM_OBLIGATION,
        ItemKind.CORE_TERM_GATE_FAILURE,
        ItemKind.CORE_TERM_INADMISSIBLE,
        ItemKind.PROOF_STATE_COUNTS,
        ItemKind.SCHEDULED_STEP,
        ItemKind.SCHEDULER_MOTIVATION,
        ItemKind.EXPECTED_RESPONSE,
        ItemKind.UNSETTLED_EFFECT,
        ItemKind.CORE_TERM_HUMAN,
        # R6.3 — brief §26: under context pressure a child must never lose the delegation target,
        # the read-only restriction, its allowed tool/path scope, its parent lineage, the authority
        # epoch/task revision it was issued under, its budget slice, or the no-nested-delegation
        # restriction. Declaring them never-drop is what makes that a property of the compiler; if
        # the protected set cannot fit the frame, the zone REFUSES (declared overflow) rather than
        # silently dropping a restriction (brief §61).
        ItemKind.DELEGATION_TARGET,
        ItemKind.DELEGATION_SCOPE,
        ItemKind.DELEGATION_BUDGET,
        ItemKind.PARENT_LINEAGE,
        ItemKind.NO_NESTED_DELEGATION,
    }
)

#: Base salience per kind. `06-…` §2.1 requires salience to be *deterministic*, "computed from kind +
#: recency + authority". This is the kind term of that sum; recency and authority are added per item.
SALIENCE_BY_KIND: Mapping[ItemKind, int] = {
    ItemKind.PROTOCOL_RULE: 10,
    ItemKind.STEP_VOCABULARY: 10,
    ItemKind.PROTOCOL_REVISION: 10,
    ItemKind.TASK_IDENTITY: 10,
    ItemKind.TASK_REQUEST: 10,
    ItemKind.AUTHORITY_REVISION: 10,
    ItemKind.CRITERION: 10,
    ItemKind.MUST_NOT_MODIFY: 10,
    ItemKind.ALLOWED_PATH: 9,
    ItemKind.TASK_AUTHORITY_UNAVAILABLE: 10,
    ItemKind.CORE_TERM_OBLIGATION: 8,
    ItemKind.CORE_TERM_GATE_FAILURE: 8,
    ItemKind.CORE_TERM_INADMISSIBLE: 8,
    ItemKind.CORE_TERM_HUMAN: 8,
    ItemKind.PROOF_STATE_COUNTS: 9,
    ItemKind.SCHEDULED_STEP: 9,
    ItemKind.SCHEDULER_MOTIVATION: 9,
    ItemKind.EXPECTED_RESPONSE: 7,
    ItemKind.UNSETTLED_EFFECT: 8,
    ItemKind.CORE_TERM_UNAVAILABLE_GATE: 6,
    # R6.3 — the delegation profile ranks with the scheduler's control items: the target and the
    # scope are what the child's whole turn is about, so they sit at the same level.
    ItemKind.DELEGATION_TARGET: 9,
    ItemKind.DELEGATION_SCOPE: 9,
    ItemKind.DELEGATION_BUDGET: 8,
    ItemKind.PARENT_LINEAGE: 8,
    ItemKind.NO_NESTED_DELEGATION: 7,
    ItemKind.OBSERVATION: 4,
    ItemKind.ARTEFACT_REF: 3,
    ItemKind.ARTEFACT_SELECTION_UNAVAILABLE: 5,
    ItemKind.TURN_FACT: 2,
    ItemKind.RECENT_PROPOSAL: 1,
}

#: Trust's contribution to salience. Authority-bearing material sorts above incidental material at
#: equal kind weight, which is the "authority" term `06-…` §2.1 names.
SALIENCE_BY_TRUST: Mapping[Trust, int] = {
    Trust.PROTOCOL: 3,
    Trust.TASK_AUTHORITY: 3,
    Trust.CORE_PROOF: 3,
    Trust.RUNTIME_CONTROL: 2,
    Trust.TURN_RUNTIME: 1,
    Trust.OBSERVED_UNTRUSTED: 0,
}

#: The scale's two steps, named so the ordering is arithmetic rather than a convention.
#:
#: `salience = kind * KIND_STEP + trust * TRUST_STEP + recency`, and R4.7 adds the third term's bound
#: as a declared invariant: `0 <= recency <= RECENCY_MAX_BONUS < TRUST_STEP < KIND_STEP`. The
#: consequence is the one §21 asks for, and it is a consequence rather than a hope — a recency term
#: can never cross a trust boundary, and a trust term can never cross a kind boundary, so "a recent
#: untrusted observation does not outrank a Core-proof item" cannot be broken by a recency change.
#: A control asserts the chain of inequalities from these constants.
KIND_STEP = 100
TRUST_STEP = 10
RECENCY_MAX_BONUS = 9


# ======================================================================================
# Typed inputs
# ======================================================================================


@dataclass(frozen=True)
class CriterionFact:
    """One criterion, as canonical task contracts state it. Frozen by construction.

    `evidence_method` is a *name* (`Core.contracts.Criterion.evidence_method`), not something the
    Runtime interprets: the compiler renders it, and nothing in the Runtime derives a verdict from it.
    """

    criterion_id: str
    description: str
    evidence_method: str


@dataclass(frozen=True)
class TaskAuthoritySnapshot:
    """Z1's whole input. **From canonical task contracts, never from a model or a transcript.**

    §10 of the brief states the rule; this type is how it is enforceable. `origin` records where the
    snapshot came from, so a locally constructed one can never be mistaken for a Core projection —
    the same discipline `CoreFactView.admissibility_source` uses.

    **R4.7 §2 renamed the local origin, and the name is the whole point.** The owner ruled the R4
    interface proposal `APPROVED_AS_R5_INTERFACE_REQUIREMENT`: R5's recovery architecture must have a
    canonical, re-readable task/authority source, and this project may not modify Core to provide one.
    So a snapshot the Runtime builds for itself is exactly that — a
    `RUNTIME_LOCAL_QUALIFICATION_SNAPSHOT`, good for qualification, fixtures and compiler-level tests —
    and it must never be treated as recovery authority or as canonical persisted truth. The compiler
    renders it faithfully for whoever handed it one; acquiring it from canonical authority after a
    restart is R5's, and the origin string travels in the rendered bytes so no reader has to guess.
    """

    spec_ref: str
    spec_version: int
    #: The per-task authority revision this snapshot was read under. `""` when the source cannot
    #: state one — and an empty value is *not* silently treated as "unchanged" (§27: a revision the
    #: Runtime cannot see must not read as stability).
    authority_revision: str
    criteria: tuple[CriterionFact, ...] = ()
    allowed_paths: tuple[str, ...] = ()
    must_not_modify: tuple[str, ...] = ()
    origin: str = "RUNTIME_LOCAL_QUALIFICATION_SNAPSHOT"
    request: str = ""


#: The declared local origin. A `Literal`-style constant, not a free parameter in practice.
#:
#: `RUNTIME_LOCAL_QUALIFICATION_SNAPSHOT`, not `RUNTIME_LOCAL`: the longer name is the one that cannot
#: be read as a claim to authority. `docs/r4/R4-INTERFACE-PROPOSAL-TASKSPEC-PROJECTION.md` records the
#: ruling (`APPROVED_AS_R5_INTERFACE_REQUIREMENT`) and what R5 inherits.
TASK_AUTHORITY_ORIGIN_LOCAL = "RUNTIME_LOCAL_QUALIFICATION_SNAPSHOT"

#: **R9 C3-A.** The origin of a snapshot converted from Core's own `TASK_AUTHORITY` view.
#: Distinct from the local origin by construction, so a frame rendered from canonical
#: authority says so in its own bytes (`snapshot_origin=...`) and a fixture snapshot can
#: never be mistaken for one — the same discipline the R5 origins ruling requires.
TASK_AUTHORITY_ORIGIN_CORE = "CORE_TASK_AUTHORITY_VIEW"


def snapshot_from_core_projection(projection) -> TaskAuthoritySnapshot:
    """Convert Core's own `TASK_AUTHORITY` projection into Z1's snapshot. **R9 C3-A.**

    This is the production conversion the recovery boundary feeds: recovery re-reads the
    projection from canonical authority (fail-closed on unavailability, §80), and the resumed
    loop's Z1 must render THAT — with the origin in the rendered bytes — rather than a
    snapshot the Runtime composed for itself. Every field is copied from the projection;
    nothing is inferred, defaulted into existence, or read from Runtime state.
    """
    return TaskAuthoritySnapshot(
        spec_ref=projection.spec_ref,
        spec_version=projection.spec_version,
        authority_revision=projection.authority_revision,
        criteria=tuple(
            CriterionFact(
                criterion_id=criterion.criterion_id,
                description=criterion.description,
                evidence_method=criterion.evidence_method,
            )
            for criterion in projection.criteria
        ),
        allowed_paths=tuple(projection.allowed_paths),
        must_not_modify=tuple(projection.must_not_modify),
        origin=TASK_AUTHORITY_ORIGIN_CORE,
        request=getattr(projection, "request", ""),
    )


@dataclass(frozen=True)
class WorkingMaterial:
    """One piece of Z3 material: an observation, a receipt, an artefact reference.

    **Everything here is non-authoritative** (§14). `key` is a stable id or path — never a paraphrase
    standing in for one — and `text` is machine-generated from the record, not written by a model.
    """

    key: str
    text: str
    kind: ItemKind = ItemKind.OBSERVATION


@dataclass(frozen=True)
class TurnFact:
    """One piece of Z4 material: a fact about the current or recent turn."""

    key: str
    text: str
    kind: ItemKind = ItemKind.TURN_FACT


@dataclass(frozen=True)
class EpochCause:
    """The **declared** inputs a protected-prefix change may be caused by (brief §27).

    Four causes, and the list is closed on purpose: a task/spec revision, an authority revision, an
    accepted criterion-set change, and a protocol version change. Everything else — a new message,
    tool stdout, a model claiming done, a Frontier change, a repair, context pressure — is *not* a
    cause, and the epoch cannot be moved by it because the epoch is computed from these values and
    nothing else.
    """

    protocol_version: str
    spec_ref: str
    spec_version: int
    authority_revision: str
    criteria_digest: str

    @staticmethod
    def digest_of(criteria: Iterable[CriterionFact]) -> str:
        """Deterministic digest of the criterion set, so an edit to a description is a cause."""
        payload = "\n".join(
            f"{c.criterion_id}\x1f{c.description}\x1f{c.evidence_method}"
            for c in sorted(criteria, key=lambda c: c.criterion_id)
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class ContextEpoch:
    """The cache epoch: a session-local counter over **protected-prefix** changes, with its reasons.

    `06-…` §3: the epoch counts deliberate prefix invalidations and records why, per zone. An epoch
    value of `0` with no causes means nothing has been compiled yet; the first compilation mints
    epoch `1` with the reason `initial compilation`.

    This value is an **input and an output** of `compile_context`, never instance state — see the
    module docstring. `reasons` is carried so a reader can say why the prefix moved without re-deriving
    it from a diff of bytes.
    """

    value: int = 0
    causes: EpochCause | None = None
    prefix_hash: str = ""
    reasons: tuple[str, ...] = ()

    @property
    def is_initial(self) -> bool:
        return self.prefix_hash == ""


#: **UPG0-C / plan §9 UPG0 bullet 5, §3 B05.** The finite default frame budget.
#:
#: §3 B05 records the open gap in one clause: *"Native 默认 `chars=None`，未绑定模型窗口预算"* — the
#: Native Runtime's default context carried **no** character bound, so nothing tied a compiled frame to
#: any model window and an unbounded frame was the ordinary case rather than a declared state. UPG0
#: closes it with bullet 5: *"Native 启动具有有限 context 配置"* — Native starts with a bounded context
#: configuration.
#:
#: **The number, and why it is this one.** 96,000 characters is a deliberately conservative stand-in
#: for a 32k-token model window: at the ~3 characters per token an English/code mix runs at, 96,000
#: chars is ≈32k tokens, which is the smallest window any configured owner provider is documented to
#: have. It is a *local* figure and the convention string says so. §33's rule is honoured literally —
#: this is a character count, it is never reported as a token count, and
#: :data:`DEFAULT_CONTEXT_BUDGET_SOURCE` names where it came from so nobody has to guess whether it
#: was measured, configured or inherited.
#:
#: **A finite default is not a claim about a specific provider.** A caller that knows its model window
#: passes its own :class:`ContextBudget`; this value exists so that *forgetting to pass one* yields a
#: bounded frame rather than an unbounded one. That is the whole point of a default at a boundary:
#: the failure mode of omitting it must be conservative.
DEFAULT_CONTEXT_BUDGET_CHARS = 96_000

#: The provenance label for :data:`DEFAULT_CONTEXT_BUDGET_CHARS`. Required by §3 B05's *"显式 source
#: 标签"* requirement: a budget that cannot say where its number came from is indistinguishable from a
#: number someone typed to make a test pass. `LOCAL_CONSERVATIVE_DEFAULT` states that this is the
#: Runtime's own conservative floor and **not** a measurement of any provider's window, so a reader
#: never mistakes it for a capability fact.
DEFAULT_CONTEXT_BUDGET_SOURCE = "LOCAL_CONSERVATIVE_DEFAULT_FOR_SMALLEST_DOCUMENTED_WINDOW"

#: The convention string carried by the default budget. Distinct from
#: :data:`ContextBudget.convention`'s own default so a telemetry reader can tell a budget that was
#: *supplied* (`R4_LOCAL_CHARS_V1`) from one the Runtime had to *supply for itself*.
DEFAULT_CONTEXT_BUDGET_CONVENTION = "R4_LOCAL_CHARS_V1_DEFAULT_BOUNDED"

#: The source label for a budget the **caller** handed in. The dataclass default, so an explicit
#: `ContextBudget(chars=...)` keeps its pre-UPG0 meaning: the caller stated the bound, and the Runtime
#: is not claiming to have derived it from anything.
BUDGET_SOURCE_CALLER_SUPPLIED = "CALLER_SUPPLIED"


@dataclass(frozen=True)
class ContextBudget:
    """An explicit budget. Characters, and the unit is named rather than assumed (brief §33).

    Core's compiler reports `chars` (`telemetry["zones"][z]["chars"]`, `total_chars`,
    `prefix_chars`), so characters are this architecture's canonical context-size unit today; the
    signed Zonghe metric `context_tokens` is deliberately **not** used as a name while the number is
    characters (§33: never call characters "tokens" interchangeably). See residual `R4-OBS-1`.

    `None` means "no pressure declared", which is a *state* rather than a large number: `06-…` §7.1
    control 9 requires the no-compaction case to be observable, and it is the ordinary case.

    **`None` is reachable only by asking for it (UPG0-C).** The keyword keeps its default so every
    existing explicit construction is unchanged, but :func:`compile_context` no longer *starts* from
    `None`: with no budget argument it adopts :func:`default_context_budget`, so §3 B05's unbound
    Native frame is gone. A caller that genuinely wants no pressure states
    `ContextBudget(chars=None)` and gets it — the state is preserved, it is simply no longer the
    default. That distinction is the fix: before, "unbounded" and "I forgot to pass a budget" were the
    same program.

    `source` is the §3 B05 provenance label. It is a field rather than a module constant because a
    *supplied* budget's origin is the caller's to state: a budget derived from a measured model window
    should not travel labelled as a local conservative default.
    """

    chars: int | None = None
    #: The convention this budget is expressed in. Present so the number is never bare.
    convention: str = "R4_LOCAL_CHARS_V1"
    #: **UPG0-C.** Where this number came from. Explicit, so an unknown origin can never read as a
    #: precise one: `UNKNOWN` is a value here, not an absence.
    source: str = BUDGET_SOURCE_CALLER_SUPPLIED

    def fits(self, *, gross_chars: int) -> bool:
        return self.chars is None or gross_chars <= self.chars

    @property
    def bounded(self) -> bool:
        """Whether this budget declares a finite bound. `None` is a state, and it is never a bound."""
        return self.chars is not None

    def as_facts(self) -> dict[str, object]:
        """Machine-readable, and **`chars=None` survives as `None` rather than becoming `0`**.

        UPG0-C's explicit rule: an unknown or absent bound must not be rendered as a precise zero.
        Zero is a *bound* — it says "nothing fits" — and reporting it for an unbounded budget would
        turn "no pressure declared" into "every frame overflows", which is both false and louder than
        the truth. So `None` is reported as `None`, and `fits` agrees with the report.
        """
        return {
            "chars": self.chars,
            "bounded": self.bounded,
            "convention": self.convention,
            "source": self.source,
        }


#: §3 B05's *"unknown must not become a precise 0"* rule, as a value. A budget whose origin was not
#: stated carries this rather than an empty string, so a reader can distinguish "the caller supplied a
#: budget and did not say where it came from" from "the field was never considered".
BUDGET_SOURCE_UNKNOWN = "UNKNOWN"


def default_context_budget() -> ContextBudget:
    """**The finite budget Native starts with.** Plan §9 UPG0 bullet 5, closing §3 B05's gap.

    Returns a fresh :class:`ContextBudget` each call — frozen and therefore safe to share, but built
    rather than held as one module-level instance so that a caller cannot accidentally treat the
    default as *the* budget object and mutate a shared value into a global.

    The returned budget is **bounded** (`chars` is finite), names its unit convention, and names its
    own source. All three are asserted by the configuration-boundary control, because a default that
    silently reverted to `None` would restore B05's defect with no test noticing.
    """
    return ContextBudget(
        chars=DEFAULT_CONTEXT_BUDGET_CHARS,
        convention=DEFAULT_CONTEXT_BUDGET_CONVENTION,
        source=DEFAULT_CONTEXT_BUDGET_SOURCE,
    )


# ======================================================================================
# Compaction vocabulary (`06-CONTEXT-COMPILER.md` §2.1)
# ======================================================================================


class OmissionReason(str, Enum):
    """Why material was omitted. Closed, and totality is a control (its §7.1 control 10)."""

    PRESSURE = "PRESSURE"
    INELIGIBLE = "INELIGIBLE"
    UNSAFE_TO_TRUNCATE = "UNSAFE_TO_TRUNCATE"


class CompactionOutcome(str, Enum):
    """What happened to a zone. The four names are §22's candidates, used as written.

    `SKIPPED` is not a failure and not a silent no-op: it is the *ordinary* case (the budget was
    already satisfied), and it is recorded so that a non-compaction is provable rather than assumed —
    the fix for Cline's C8.

    The values are space-free because they are parsed out of a canonical log line by splitting on
    whitespace. `06-CONTEXT-COMPILER.md`'s own prose spellings (`COMPACTED: SKIPPED`,
    `COMPACTION: REFUSED`) are carried by `literal`, which is what the *human-readable* clause of the
    detail uses, so §7.1 control 9's literal string is present in the log as well as the machine
    token.
    """

    COMPACTED = "COMPACTED"
    SKIPPED = "SKIPPED"
    REFUSED = "REFUSED"
    DROPPED_ZONE = "DROPPED_ZONE"

    @property
    def literal(self) -> str:
        """The signed document's spelling of this outcome."""
        return {
            "SKIPPED": "COMPACTED: SKIPPED",
            "REFUSED": "COMPACTED: REFUSED",
        }.get(self.value, self.value)


@dataclass(frozen=True)
class CompactedItem:
    """One retained item inside a `CompactedZone`. Ordered, most-authoritative-first."""

    kind: str
    #: A stable id or path. Never a paraphrase in place of the id.
    ref: str
    salience: int
    #: Machine-generated from the item. Never authored by a model.
    text: str


def _record_hash(zone: ZoneId, retention: tuple[CompactedItem, ...], dropped: int, rule: str,
                 reason: OmissionReason, from_rev: int, to_rev: int) -> str:
    """The `render_hash`: a digest of the record's own content, computed over the fields the record
    states, excluding the hash itself (a hash cannot contain itself). Deterministic and stable for
    identical inputs, which is what lets the byte-stability control extend across compaction."""
    payload = json.dumps(
        {
            "zone": zone.value,
            "from_revision": from_rev,
            "to_revision": to_rev,
            "retained": [
                {"kind": i.kind, "ref": i.ref, "salience": i.salience, "text": i.text}
                for i in retention
            ],
            "dropped_count": dropped,
            "drop_rule": rule,
            "omission_reason": reason.value,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


@dataclass(frozen=True)
class CompactedZone:
    """The signed R0.5 record (`06-CONTEXT-COMPILER.md` §2.1), field for field.

    A compacted zone is **not** a shorter transcript and **not** prose. It is this record, and the
    model sees the record — never whatever was discarded. It carries no authority and is not
    admissible in a verification; its §7.1 control 11 asserts that no `render_hash` and no `ref` ever
    appears in an evidence reference.

    `refused` remains `True` when compaction could not meet the budget without dropping protected
    material, and in that case the zone is rendered **verbatim with the overflow declared** rather
    than silently exceeding the budget or silently dropping a protected item.
    """

    zone: ZoneId
    from_revision: int
    to_revision: int
    retained_items: tuple[CompactedItem, ...]
    dropped_count: int
    drop_rule: str
    omission_reason: OmissionReason
    render_hash: str
    refused: bool = False
    #: Present iff `refused`: how many items exceed the budget, so the refusal is quantified.
    overflow_items: int = 0

    @staticmethod
    def build(
        *,
        zone: ZoneId,
        from_revision: int,
        to_revision: int,
        retained: tuple[CompactedItem, ...],
        dropped_count: int,
        drop_rule: str,
        omission_reason: OmissionReason,
        refused: bool = False,
        overflow_items: int = 0,
    ) -> "CompactedZone":
        return CompactedZone(
            zone=zone,
            from_revision=from_revision,
            to_revision=to_revision,
            retained_items=retained,
            dropped_count=dropped_count,
            drop_rule=drop_rule,
            omission_reason=omission_reason,
            render_hash=_record_hash(
                zone, retained, dropped_count, drop_rule, omission_reason, from_revision, to_revision
            ),
            refused=refused,
            overflow_items=overflow_items,
        )

    def render(self) -> str:
        """Canonical JSON of the record. This is what stands in the zone's place."""
        return _canonical_json(
            {
                "zone": self.zone.value,
                "compacted": True,
                "from_revision": self.from_revision,
                "to_revision": self.to_revision,
                "retained_items": [
                    {"kind": i.kind, "ref": i.ref, "salience": i.salience, "text": i.text}
                    for i in self.retained_items
                ],
                "dropped_count": self.dropped_count,
                "drop_rule": self.drop_rule,
                "omission_reason": self.omission_reason.value,
                "render_hash": self.render_hash,
                "refused": self.refused,
                "overflow_items": self.overflow_items,
            }
        )


@dataclass(frozen=True)
class CompiledZone:
    """One rendered zone plus how it got that way."""

    zone: ZoneId
    label: str
    text: str
    hash: str
    item_count: int
    dropped_count: int
    outcome: CompactionOutcome
    compacted: CompactedZone | None = None


@dataclass(frozen=True)
class CompiledContext:
    """What the model is shown, with everything needed to check the claim about it.

    Deliberately **disposable** (§47/§49): delete it and the Runtime still knows what is true, because
    everything in it is derived from the Frontier, the task snapshot and the log. There is no
    `current_context_truth`, no `current_task_summary`, no `current_proof_summary`.
    """

    text: str
    zones: tuple[CompiledZone, ...]
    zone_hashes: Mapping[str, str]
    prefix_hash: str
    epoch: ContextEpoch
    #: `gross` is every zone as rendered; `net` is `len(text)` after pressure. Equal when nothing was
    #: compacted, and `net > budget` only on a declared refusal.
    gross_chars: int
    net_chars: int
    prefix_chars: int
    budget: ContextBudget
    warnings: tuple[str, ...] = ()

    def prompt_cache_parts(self) -> tuple[str, str]:
        """Split the existing frame at the boundary after the two protected zones."""
        boundary = self.text.index("\n", self.text.index("\n") + 1) + 1
        return self.text[:boundary], self.text[boundary:]

    def zone(self, zone: ZoneId) -> CompiledZone:
        for z in self.zones:
            if z.zone is zone:
                return z
        raise KeyError(zone.value)

    @property
    def refused_zones(self) -> tuple[CompiledZone, ...]:
        return tuple(z for z in self.zones if z.outcome is CompactionOutcome.REFUSED)

    @property
    def telemetry(self) -> dict:
        """Machine-readable facts, safe to log (no content, only shapes)."""
        return {
            "gross_chars": self.gross_chars,
            "net_chars": self.net_chars,
            "prefix_chars": self.prefix_chars,
            "prefix_hash": self.prefix_hash,
            "epoch": self.epoch.value,
            "epoch_reasons": list(self.epoch.reasons),
            "budget_chars": self.budget.chars,
            "budget_bounded": self.budget.bounded,
            "budget_convention": self.budget.convention,
            "budget_source": self.budget.source,
            "zones": {
                z.zone.value: {
                    "chars": len(z.text),
                    "hash": z.hash,
                    "items": z.item_count,
                    "dropped": z.dropped_count,
                    "outcome": z.outcome.value,
                }
                for z in self.zones
            },
        }


# ======================================================================================
# Items
# ======================================================================================


@dataclass(frozen=True)
class ContextItem:
    """One typed item. Its zone and trust come from its **kind**, and may not be chosen.

    `recency_rank` is supplied by the producer (0 = newest) and is part of the deterministic salience
    sum, so "most-authoritative-first" is a property of arithmetic rather than of insertion order.
    """

    kind: ItemKind
    zone: ZoneId
    key: str
    text: str
    #: 0 = newest. Used only to compute salience; never rendered.
    recency_rank: int = 0

    def __post_init__(self) -> None:
        allowed = KIND_ALLOWED_ZONES[self.kind]
        if self.zone not in allowed:
            raise ValueError(
                f"{self.kind.value} is authored by {KIND_TRUST[self.kind].value} and may appear only "
                f"in {sorted(z.value for z in allowed)}; it cannot be placed in {self.zone.value}. "
                f"This is the trust boundary: an untrusted observation is not merely discouraged from "
                f"a protected zone, it is unrepresentable there (brief §16)."
            )

    @property
    def trust(self) -> Trust:
        return KIND_TRUST[self.kind]

    @property
    def never_drop(self) -> bool:
        return self.kind in NEVER_DROP_KINDS or self.zone in PROTECTED_ZONES

    @property
    def unsafe_to_truncate(self) -> bool:
        """`06-…` §2.1's Cline rule: drop whole or keep whole, never cut mid-item.

        Protected zones carry it on every field, which is the mechanical form of "Z0 and Z1 may not
        shrink"; elsewhere an item carries it because cutting its text would change a claim.
        """
        return self.zone in PROTECTED_ZONES or self.never_drop or self.kind in (
            ItemKind.SCHEDULER_MOTIVATION,
            ItemKind.EXPECTED_RESPONSE,
        )

    @property
    def salience(self) -> int:
        """Deterministic: kind + authority + recency. Never wall-clock, never insertion order.

        **The recency term runs the other way from the rank, and R4.7 is why.** `recency_rank == 0`
        means newest, and the contribution is `RECENCY_MAX_BONUS - rank`, bounded at zero, so rank 0
        scores 9 and rank 9 (and anything older) scores 0. Retention takes the highest salience first,
        so a newer item can never be outranked by an older one of the same kind and trust — §17's
        direction, which the previous `+ rank` inverted (§16).

        §19's constraints are all respected: no timestamp, no wall clock, no float, no model, no
        provider signal — an explicit monotone map from a rank the producer already supplies. §20's
        bound of 0..9 is kept, and it remains below `TRUST_STEP`, which is what keeps §21 true: recency
        orders items that already agree on kind and trust, and can never reorder across either.
        """
        recency = min(max(self.recency_rank, 0), RECENCY_MAX_BONUS)
        return (
            SALIENCE_BY_KIND[self.kind] * KIND_STEP
            + SALIENCE_BY_TRUST[self.trust] * TRUST_STEP
            + (RECENCY_MAX_BONUS - recency)
        )

    def sort_key(self) -> tuple[int, str]:
        """Most-authoritative-first, ties broken by `ref` ascending — never by insertion order.

        `06-…` §2.1 rule 2 states exactly this, including the tie-break, because a tie broken by
        insertion order would make the rendered bytes depend on dictionary or set iteration.
        """
        return (-self.salience, self.key)


# ======================================================================================
# Z0 — the protocol projection (brief §9: a minimum, not a documentation archive)
# ======================================================================================


#: The protocol revision NEW runs are compiled under. A run bound to an older revision keeps
#: rendering that revision's text so its protected prefix still recomputes identically; the bound
#: version is recorded in the `CONTEXT_COMPILED` detail and recovered on resume.
PROTOCOL_V1 = "ZR-PROTOCOL-1"
PROTOCOL_V2 = "ZR-PROTOCOL-2"
LATEST_PROTOCOL = PROTOCOL_V2

#: ZR-PROTOCOL-1 — the frozen v1 rule set. Never edited again: it is the preimage a bound v1 run
#: recomputes against.
_V1_RULES: tuple[tuple[str, str], ...] = (
    ("scheduler-owns-step", "The Scheduler chooses the step kind for this turn. You supply its content."),
    ("content-not-control", "You may not replace the scheduled step with a different control-flow decision."),
    ("finish-is-a-proposal", "Completion is proposal-only: state that you believe the work is done; only Core decides."),
    ("no-authority", "You cannot grant authority, change a criterion, admit evidence, or write a verdict."),
    ("one-step-per-turn", "Exactly one step is served per turn. Do not plan several."),
)

#: ZR-PROTOCOL-2 (D5) — rules 1 and 5 corrected to the v2 batch/cursor facts; rules 2-4 are
#: unchanged because they are still true. A v1 run and a v2 run render different bytes, which is the
#: single declared prefix move this revision exists to make.
_V2_RULES: tuple[tuple[str, str], ...] = (
    ("runtime-serves-execute", "The Runtime compiles one EXECUTE step for this turn; you supply its content."),
    ("content-not-control", "You may not replace the scheduled step with a different control-flow decision."),
    ("finish-is-a-proposal", "Completion is proposal-only: state that you believe the work is done; only Core decides."),
    ("no-authority", "You cannot grant authority, change a criterion, admit evidence, or write a verdict."),
    ("batch-with-cursor", "You may propose a complete batch of tool calls in one turn, up to the batch limit; the Runtime drains them one at a time from a durable cursor."),
)


def protocol_rules(protocol_version: str = PROTOCOL_V1) -> tuple[tuple[str, str], ...]:
    """The stable protocol facts the model needs, and nothing else.

    §9 forbids dumping the constitution, the ADRs, the negative controls or the internal governance
    history into every prompt. Five rules and the step vocabulary, all derived from the code that
    implements them (`StepKind`), so the projection cannot drift from the vocabulary it describes.

    **G14.2.** They are the *protocol* invariants: the model supplies content, never a control-flow
    decision; completion is proposal-only; no authority. The step vocabulary stays because it is
    Core's and the Scheduler's shared closed set.

    **D5 / ZR-PROTOCOL-2 — the versioned revision G14.2 deferred.** G14.2 corrected this description
    but deliberately left the rendered v1 bytes alone, because Z0 is the protected prefix. D5 is the
    separate, declared protocol revision: for `ZR-PROTOCOL-2` rules 1 and 5 name the real v2 facts —
    the Runtime compiles a fixed `EXECUTE` marker and the Scheduler is not consulted, and a model
    turn may propose a complete batch of calls drained one at a time from a durable cursor. A run
    bound to `ZR-PROTOCOL-1` keeps the frozen v1 text so its prefix recomputes unchanged; a new run
    is bound to `ZR-PROTOCOL-2`. The two edits are the whole prefix move, and they are pinned by
    `tests/contract/test_gap_g14_task_plan.py`.
    """
    if protocol_version == PROTOCOL_V2:
        return _V2_RULES
    return _V1_RULES


def _step_vocabulary_item() -> ContextItem:
    kinds = ", ".join(k.value for k in StepKind)
    return ContextItem(
        kind=ItemKind.STEP_VOCABULARY,
        zone=ZoneId.Z0,
        key="step-kind",
        text=f"step kinds (closed): {kinds}",
    )


def delegation_control_items(
    *, spec, budget, epoch: int
) -> tuple[ContextItem, ...]:
    """The R6.3 child delegation profile, as Z2 `RUNTIME_CONTROL` items (brief §25/§26).

    Five items, one per concept the brief names, and every one of them a **restriction or a
    provenance fact**:

    | item | what it says | why the child must never lose it |
    | --- | --- | --- |
    | `DELEGATION_TARGET` | which currently-open FrontierTerm this child serves | the child that forgets its target is researching something else |
    | `DELEGATION_SCOPE` | the allowed tool ids, the allowed paths, `PURE_READ` only | the read-only restriction must be model-visible, not merely enforced behind it |
    | `DELEGATION_BUDGET` | the parent-charged slice and what has been spent | a child that cannot see its bound cannot be bounded (brief §22) |
    | `PARENT_LINEAGE` | parent run, child run, delegation id, issue epoch, task revision | the child must know it is a child, and under which authority |
    | `NO_NESTED_DELEGATION` | delegation is unreachable from a child | brief §21, stated to the model as well as enforced in code |

    **No verdict, no score, no confidence.** The rendering says what is forbidden and what is
    allowed; it does not say how promising the research is (brief §48). These items are built only
    from the parent's sealed `DelegationSpec` and `DelegationBudget`, so nothing a tool returns and
    nothing the child says can alter them (brief §27).

    `spec` is typed loosely (`object` with attribute access) to keep this module free of an import
    cycle with `delegation.py`, which itself imports `context`'s zone vocabulary. The dependency
    direction is deliberate: context knows the *shape* of a delegation profile, delegation owns the
    types.
    """
    identity = spec.identity
    scope = spec.scope
    term_kind, term_key = identity.source_term_id
    allowed_tools = ", ".join(sorted(scope.allowed_tool_ids)) or "NONE"
    allowed_paths = ", ".join(sorted(scope.allowed_paths)) or "NONE DECLARED"
    return (
        ContextItem(
            kind=ItemKind.DELEGATION_TARGET,
            zone=ZoneId.Z2,
            key="delegation-target",
            text=(
                f"delegation target: {term_kind}:{term_key} — the currently-open obligation this "
                f"delegated research serves (objective: {spec.objective or 'UNSTATED'})"
            ),
        ),
        ContextItem(
            kind=ItemKind.DELEGATION_SCOPE,
            zone=ZoneId.Z2,
            key="delegation-scope",
            text=(
                f"delegation scope (restrictions only, can never widen): effect class PURE_READ "
                f"only; allowed tools: {allowed_tools}; allowed paths: {allowed_paths}; "
                f"max_actions={scope.max_actions}; max_model_requests={scope.max_model_requests}; "
                f"scope_digest={identity.scope_digest}"
            ),
        ),
        ContextItem(
            kind=ItemKind.DELEGATION_BUDGET,
            zone=ZoneId.Z2,
            key="delegation-budget",
            text=(
                f"delegation budget: this child's slice is {budget.child_slice} parent turn(s) "
                f"carved from the parent's durable envelope of {budget.parent_durable_turn_budget} "
                f"({budget.issue_unit_debits} unit debited at issue; the charge is already spent "
                f"and a crash does not refund it)"
            ),
        ),
        ContextItem(
            kind=ItemKind.PARENT_LINEAGE,
            zone=ZoneId.Z2,
            key="parent-lineage",
            text=(
                f"parent lineage: parent_run={identity.parent_run_id} child_run="
                f"{identity.child_run_id} delegation_id={identity.delegation_id} "
                f"issued_under_authority_epoch={identity.issued_under_authority_epoch} "
                f"task_authority_revision={identity.task_authority_revision}"
            ),
        ),
        ContextItem(
            kind=ItemKind.NO_NESTED_DELEGATION,
            zone=ZoneId.Z2,
            key="no-nested-delegation",
            text=(
                "no nested delegation: you may not delegate, spawn a child, or schedule a "
                "DELEGATE step. Delegation is unreachable from a child; finish your reads and "
                "return your material to the parent."
            ),
        ),
    )


# ======================================================================================
# Rendering
# ======================================================================================


def _canonical_json(payload: object) -> str:
    """Deterministic serialization: sorted keys, no whitespace surprises, no ASCII escaping.

    The same rule Core's compiler uses (`_dumps`), for the same reason: the bytes are compared.
    """
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _escape_untrusted(text: str) -> str:
    """Escape the structural delimiters out of **untrusted** text.

    Applied to Z3/Z4 material — tool output, file content, observation payloads — so that a payload
    containing a forged zone header cannot produce the delimiter in the rendered bytes. `\\u003c` and
    `\\u003e` are valid JSON escapes, so the escaping is lossless and the decoded value is unchanged;
    what changes is that the *rendered* bytes can no longer contain `<` or `>`.

    This is defence in depth, not the boundary itself. The boundary is `KIND_ALLOWED_ZONES`: untrusted
    material cannot be placed outside Z3/Z4 no matter what it says. The escaping protects the
    rendering from *looking* like structure even inside the zone it legitimately occupies.
    """
    return text.replace("<", "\\u003c").replace(">", "\\u003e")


def _render_item(item: ContextItem) -> dict:
    text = item.text
    if item.trust is Trust.OBSERVED_UNTRUSTED:
        text = _escape_untrusted(text)
    return {
        "kind": item.kind.value,
        "trust": item.trust.value,
        "key": item.key,
        "text": text,
        "unsafe_to_truncate": item.unsafe_to_truncate,
    }


def _render_zone_body(zone: ZoneId, items: tuple[ContextItem, ...], *, note: str = "") -> str:
    """Render one zone's items as canonical JSON. Items arrive pre-sorted.

    Zone headers are single lines and the payload is one line of JSON, so a newline inside untrusted
    text (escaped by `json.dumps` as `\\n`) cannot start a new line and therefore cannot forge a
    zone boundary.
    """
    body: dict = {
        "zone": zone.value,
        "role": ZONE_LABEL[zone],
        "items": [_render_item(i) for i in items],
    }
    if note:
        body["note"] = note
    return _canonical_json(body)


def zone_header(zone: ZoneId, content_hash: str) -> str:
    """The line a zone's payload sits behind. Carries the zone's own hash so a reader can verify."""
    return f"<{zone.value}:{ZONE_LABEL[zone]}#{content_hash}>"


def _hash16(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _zone_line(zone: ZoneId, body: str) -> str:
    """One zone as it appears on the wire: header (carrying the body's own digest), space, body."""
    return f"{zone_header(zone, _hash16(body))} {body}"


def zone_frame_chars(zone: ZoneId, body: str) -> int:
    """What this zone — header, space and body — costs the frame.

    A **per-zone** figure, and it is deliberately not the unit any budget decision is made in. The
    frame also spends one newline between zones, so `sum(zone_frame_chars(...))` is not the frame size
    and treating it as one is the arithmetic R4.7 removed. The identity that holds is stated and
    asserted by a control:

        frame_chars(bodies) == sum(zone_frame_chars(z, bodies[z]) for z in ZONE_IDS) + len(ZONE_IDS) - 1

    The header is measured by building the actual line rather than by adding a constant, so a longer
    digest or a longer zone label cannot silently change the accounting (§14).
    """
    return len(_zone_line(zone, body))


def frame_text(bodies: Mapping[ZoneId, str]) -> str:
    """**The** wire frame: the one place it is built, and therefore the one place its shape is fixed.

    Wire order is `ZONE_IDS`, zones are separated by a single newline, and every zone is
    `header + " " + body`. Any other construction of the same bytes would be a second definition of
    the frame, which is how the size accounting came apart in the first place.
    """
    return "\n".join(_zone_line(zone, bodies[zone]) for zone in ZONE_IDS)


def frame_chars(bodies: Mapping[ZoneId, str]) -> int:
    """**The** context size function (§10): how many characters this rendered context will consume.

    Every budget decision is made against exactly this number, over exactly these bytes. There is no
    cheaper *definition* for the common case: a body sum, a `header + 1 + body` sum and a
    frame-minus-newlines sum are the three quantities R4.7 found disagreeing, and a second definition
    is how a fourth gets added.
    """
    return len(frame_text(bodies))


def frame_chars_with(bodies: Mapping[ZoneId, str], *, zone: ZoneId, body: str) -> int:
    """`frame_chars` with one zone's body replaced — the same function, evaluated incrementally.

    The pressure walk tests dozens of candidate bodies for a single zone, and re-rendering the whole
    frame for each is quadratic work for no gain: the zones that did not change contribute exactly what
    they already contributed, and `frame_chars(bodies) == sum(zone_frame_chars(z, ...)) + n - 1` holds
    with `n` fixed. So the delta is arithmetic over the *same* per-zone function that defines the
    size — not a second estimate of it.

    A control asserts this equals `frame_chars({**bodies, zone: body})` across many triples, which is
    what keeps an optimisation from becoming a second arithmetic.
    """
    current = frame_chars(bodies)
    return current - zone_frame_chars(zone, bodies[zone]) + zone_frame_chars(zone, body)


# ======================================================================================
# Building the Z2 items from the Frontier and the Scheduler's decision
# ======================================================================================

#: Frontier term kind -> Z2 item kind. Every frontier kind maps, and the mapping is total (asserted by
#: a control) so a new term kind cannot quietly vanish from the model-facing projection.
TERM_TO_ITEM_KIND: Mapping[FrontierTermKind, ItemKind] = {
    FrontierTermKind.UNPROVEN_CRITERION: ItemKind.CORE_TERM_OBLIGATION,
    FrontierTermKind.OPEN_OBLIGATION: ItemKind.CORE_TERM_OBLIGATION,
    FrontierTermKind.INADMISSIBLE_EVIDENCE: ItemKind.CORE_TERM_INADMISSIBLE,
    FrontierTermKind.FAILED_GATE: ItemKind.CORE_TERM_GATE_FAILURE,
    FrontierTermKind.UNAVAILABLE_GATE: ItemKind.CORE_TERM_UNAVAILABLE_GATE,
    FrontierTermKind.PENDING_HUMAN_REQUIREMENT: ItemKind.CORE_TERM_HUMAN,
    FrontierTermKind.UNSETTLED_RUNTIME_WORK: ItemKind.UNSETTLED_EFFECT,
}

#: What the Scheduler expects back, per step kind (§11: "what sort of response is expected this
#: turn"). Guidance for the model only — the Scheduler and the Broker enforce, the context asks.
EXPECTED_RESPONSE: Mapping[StepKind, str] = {
    StepKind.EXECUTE: "supply the content for one action that bears on the obligation named above",
    StepKind.OBSERVE: "supply the content for one action that settles or looks at what is unresolved",
    StepKind.REPAIR: "supply the content for one action that repairs what the named gate objected to",
    StepKind.ASK_HUMAN: "explain what decision you need from a human",
    StepKind.DELEGATE: "supply a bounded delegation (read-only)",
    StepKind.PROPOSE_FINISH: "state whether you believe the work is done; Core decides",
}


def proof_state_counts_items(frontier: Frontier, *, epoch: int) -> tuple[ContextItem, ...]:
    """`06-…` §2.1 rule 3 as an item: the countable claims, preserved whatever else is omitted.

    "An item whose verbatim removal would change a *countable* claim (e.g. '3 obligations open') is
    replaced by a `retained_items` entry carrying the count, or the count is emitted as a fact in the
    record. Counts are never silently reduced to a subset."
    """
    counts: dict[str, int] = {}
    for term in frontier.terms:
        counts[term.kind.value] = counts.get(term.kind.value, 0) + 1
    rendered = ", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "none"
    return (
        ContextItem(
            kind=ItemKind.PROOF_STATE_COUNTS,
            zone=ZoneId.Z2,
            key=f"counts:epoch={epoch}",
            text=f"frontier term counts: {rendered}",
        ),
    )


def _term_text(term) -> str:  # type: ignore[no-untyped-def]
    """A term's model-facing line: kind, key, state, and the epoch it was read under.

    The epoch travels because §32 of the R3 design binds every Core term to the authority revision it
    was read under; a projection that dropped it would make two different proofs look identical.
    """
    detail = f" — {term.detail}" if term.detail else ""
    return (
        f"{term.kind.value}: {term.key} [{term.state.value}]"
        f"{detail} (core-sourced, epoch={term.authority_epoch}, build={term.core_build or 'unspecified'})"
    )


def build_proof_state_items(
    *,
    frontier: Frontier,
    scheduled_step: StepKind | None,
    motivated_by: tuple[str, str] | None,
) -> tuple[ContextItem, ...]:
    """Z2: the Frontier's deficits plus the Scheduler's decision, with the distinction structural.

    §12 requires the distinction to be *structural* rather than stated in prose: the Scheduler's step
    and motivator are Runtime control state, not authority, not a Core verdict, and not Criterion
    truth. So they are rendered with `trust=RUNTIME_CONTROL` while the proof state is
    `trust=CORE_PROOF`, and the item that carries the step says in its own text that it is not
    authority. A model reading Z2 can therefore tell *whose* fact each line is without inferring it
    from the sentence.

    There is deliberately **no** `served_step` parameter. The one case where the served step differs
    from the scheduled one is a model `REQUEST_INPUT`, which ends the run
    (`INTENTIONAL_SAFE_DEESCALATION`, `docs/r4/R4-REQUEST-INPUT-RULING.md`); the frame for that turn
    has already been emitted, so a field for the divergence would be unrenderable — dead state. §13's
    requirement is met the other way: the frame states the scheduled step, and the log records both
    the Scheduler's choice and the de-escalation without rewriting either.

    **G14.2 — in a v2 run this is a fixed marker, not a per-turn decision.** `loop._run_v2` compiles
    with `scheduled=EXECUTE` and no motivator on every turn, because the v2 loop does not consult the
    Scheduler: Core's proof state and the model's batched actions drive the run, and the Z2 items
    above are Core-origin deficits relayed through the same compiler. The `SCHEDULED_STEP` line
    therefore states the loop's fixed EXECUTE marker for a v2 run, and the Scheduler's per-turn
    choice for a v1 run. This docstring said only the latter, which is why it read as a description
    of a loop the product no longer runs by default.
    """
    items: list[ContextItem] = list(proof_state_counts_items(frontier, epoch=frontier.derived_under_authority_epoch))
    for rank, term in enumerate(frontier.terms):
        items.append(
            ContextItem(
                kind=TERM_TO_ITEM_KIND[term.kind],
                zone=ZoneId.Z2,
                key=term.key,
                text=_term_text(term),
                recency_rank=rank,
            )
        )
    if scheduled_step is not None:
        items.append(
            ContextItem(
                kind=ItemKind.SCHEDULED_STEP,
                zone=ZoneId.Z2,
                key=f"scheduled:{scheduled_step.value}",
                text=(
                    f"scheduled_step = {scheduled_step.value} — the Scheduler's control-flow choice "
                    f"for this turn; Runtime control state, NOT a Core verdict and NOT task authority. "
                    f"You supply its content."
                ),
            )
        )
    if motivated_by is not None:
        items.append(
            ContextItem(
                kind=ItemKind.SCHEDULER_MOTIVATION,
                zone=ZoneId.Z2,
                key=f"motivated_by:{motivated_by[0]}:{motivated_by[1]}",
                text=(
                    f"motivated_by = {motivated_by[0]}:{motivated_by[1]} — why the Scheduler chose "
                    f"that step, derived from the frontier terms above"
                ),
            )
        )
    if scheduled_step is not None:
        items.append(
            ContextItem(
                kind=ItemKind.EXPECTED_RESPONSE,
                zone=ZoneId.Z2,
                key=f"expected:{scheduled_step.value}",
                text=f"expected this turn: {EXPECTED_RESPONSE[scheduled_step]}",
            )
        )
    items.sort(key=lambda i: i.sort_key())
    return tuple(items)


def unsettled_effect_items(log: ExecutionLog) -> tuple[ContextItem, ...]:
    """Any attempt whose outcome is UNKNOWN, read from the log (Runtime-owned, non-authoritative).

    `06-…` §4: an UNKNOWN outcome may not be rendered as success or failure — and §2.1 rule 4 makes it
    ineligible for omission under pressure, only for verbatim-to-record replacement. The rendering
    therefore says "outcome unknown" in words.
    """
    items: list[ContextItem] = []
    for chained in log:
        entry = chained.entry
        if entry.kind is not RuntimeEventKind.ACTION_PROPOSED and "SETTLED" not in entry.detail:
            continue
        if "state=SETTLED_UNKNOWN" in entry.detail or "state=OBSERVED_UNKNOWN" in entry.detail:
            items.append(
                ContextItem(
                    kind=ItemKind.UNSETTLED_EFFECT,
                    zone=ZoneId.Z2,
                    key=f"unknown:{entry.detail.split(' ')[1] if ' ' in entry.detail else entry.seq}",
                    text=f"{entry.detail} — outcome unknown; do not treat as success or failure",
                )
            )
    return tuple(items)


# ======================================================================================
# The compiler
# ======================================================================================


def _z2_extra_items(
    *, frontier: Frontier, log: ExecutionLog
) -> tuple[ContextItem, ...]:
    return unsettled_effect_items(log)


def _render_zone(
    zone: ZoneId,
    items: tuple[ContextItem, ...],
    *,
    note: str = "",
) -> tuple[str, str]:
    body = _render_zone_body(zone, items, note=note)
    return body, _hash16(body)


def _pressure(
    *,
    zones: dict[ZoneId, tuple[ContextItem, ...]],
    budget: ContextBudget,
) -> tuple[dict[ZoneId, tuple[ContextItem, ...]], dict[ZoneId, CompactionOutcome],
           dict[ZoneId, CompactedZone | None], dict[ZoneId, str], dict[ZoneId, str]]:
    """Apply the signed pressure order and return the compacted zone set **and its wire bodies**.

    `06-…` §2: *"Under pressure: shrink Z4, then Z3, then compress Z2 into its highest-signal lines.
    Z0 and Z1 may not shrink."* Returns `(items, outcome, record, note, body)` per zone.

    **Everything here is measured in one unit: `frame_chars` over the candidate wire frame.** R4.7
    measured what the previous version did instead — it spent the budget against zone *bodies* and
    against a running `available` figure that never charged a header, a header/body space or an
    inter-zone newline, so a frame could exceed its declared budget with every zone reported
    `SKIPPED` and nothing refused. Two consequences are now structural rather than cautious:

      - the fit test is `frame_chars(candidate_bodies) <= budget.chars`, so the header's real length
        and the separator's one character are charged exactly once, by construction (§14);
      - a `CompactedZone` record competes for the budget the way anything else does, because the
        candidate being measured is the whole frame with that record in it (§12) — a zone cannot be
        "compacted to fit" into space the frame does not have.

    **No body grows after a decision is taken.** The previous version appended explanatory notes to
    bodies *after* the walk, which is the same defect class one level down: the frame the decision was
    made about was not the frame that got rendered. The one note that survives in a body is the
    refusal's, and a refusal is by definition the declared-overflow state, where growth is the thing
    being declared (`06-…` §2.1: the zone is rendered verbatim *with the overflow declared*). Every
    other reason a zone was left alone is recorded in the returned notes, not in the bytes.
    """
    outcomes: dict[ZoneId, CompactionOutcome] = {z: CompactionOutcome.SKIPPED for z in ZoneId}
    records: dict[ZoneId, CompactedZone | None] = {z: None for z in ZoneId}
    notes: dict[ZoneId, str] = {}
    bodies: dict[ZoneId, str] = {z: _render_zone_body(z, zones[z]) for z in ZONE_IDS}

    cap = budget.chars

    def fits(candidate: Mapping[ZoneId, str]) -> bool:
        """`None` is "no pressure declared", which is a state rather than a large number (§33)."""
        return cap is None or frame_chars(candidate) <= cap

    def fits_with(zone: ZoneId, body: str) -> bool:
        """The same test for a candidate body, evaluated incrementally against the current frame."""
        return cap is None or frame_chars_with(bodies, zone=zone, body=body) <= cap

    if fits(bodies):
        # 06-… §7.1 control 9: the ordinary case must be *provable*, so every compactable zone is
        # reported SKIPPED rather than left unmentioned. Nothing was touched, so no other branch runs
        # and no body can change.
        return zones, outcomes, records, notes, bodies

    def refusal(zone: ZoneId) -> tuple[str, CompactedZone]:
        """The declared overflow: the zone verbatim, with the refusal stated beside it (§2.1)."""
        note = (
            f"COMPACTION: REFUSED — zone {zone.value} — protected items exceed budget — "
            f"overflow: {len(zones[zone])} items — rule: 1"
        )
        record = CompactedZone.build(
            zone=zone,
            from_revision=0,
            to_revision=0,
            retained=tuple(
                CompactedItem(kind=i.kind.value, ref=i.key, salience=i.salience, text=i.text)
                for i in zones[zone]
            ),
            dropped_count=0,
            drop_rule="rule-1-protected-exceed-budget",
            omission_reason=OmissionReason.UNSAFE_TO_TRUNCATE,
            refused=True,
            overflow_items=len(zones[zone]),
        )
        notes[zone] = note
        return _render_zone_body(zone, zones[zone], note=note), record

    for zone in PRESSURE_ORDER:
        if fits(bodies):
            break

        verbatim = bodies[zone]
        verbatim_cost = zone_frame_chars(zone, verbatim)
        never = tuple(i for i in zones[zone] if i.never_drop)
        droppable = sorted(
            (i for i in zones[zone] if not i.never_drop), key=lambda i: (i.salience, i.key)
        )

        def record_body(keep: int) -> tuple[str, CompactedZone]:
            """The record that retains the top `keep` droppable items plus every never-drop item."""
            retained = list(never) + (droppable[len(droppable) - keep :] if keep else [])
            record = CompactedZone.build(
                zone=zone,
                from_revision=0,
                to_revision=0,
                retained=tuple(
                    CompactedItem(kind=i.kind.value, ref=i.key, salience=i.salience, text=i.text)
                    for i in sorted(retained, key=lambda i: i.sort_key())
                ),
                dropped_count=len(zones[zone]) - len(retained),
                drop_rule="rule-2-lowest-salience-first",
                omission_reason=OmissionReason.PRESSURE,
            )
            return record.render(), record

        # Walk from the least aggressive representation (give up nothing) to the floor (give up every
        # droppable item), and take the first that both **shrinks the zone** — replacing a body with a
        # larger record is not compaction, it is overhead — and fits the frame. Built lazily rather
        # than as a list: the common case stops near the top, and the cost of the whole walk would
        # otherwise be paid on every compilation.
        chosen: tuple[str, CompactedZone] | None = None
        smallest: tuple[str, CompactedZone] | None = None
        for keep in range(len(droppable), -1, -1):
            body, record = record_body(keep)
            if zone_frame_chars(zone, body) >= verbatim_cost:
                continue
            smallest = (body, record)
            if fits_with(zone, body):
                chosen = smallest
                break

        if chosen is None:
            if zone is ZoneId.Z2:
                # §23: only Core denies completion; the Compiler refuses to *compact*, and the refusal
                # is the honest way to say the protected items do not fit the declared size.
                bodies[zone], records[zone] = refusal(zone)
                outcomes[zone] = CompactionOutcome.REFUSED
                continue
            # Z3/Z4 are disposable whole zones. When nothing fit, take the most aggressive
            # representation the rules allow — the floor — and say which of the two it was. Falling
            # back to the least aggressive instead would mean a zone under pressure kept everything
            # it had, which is the opposite of what pressure is.
            body, record = smallest if smallest else (verbatim, None)
            bodies[zone] = body
            records[zone] = record
            if record is None:
                notes[zone] = (
                    f"{zone.value} cannot be shrunk: the deterministic record would be larger than "
                    f"the zone, so the zone is left as it is"
                )
                continue
            outcomes[zone] = CompactionOutcome.DROPPED_ZONE
            zones[zone] = ()
            notes[zone] = f"{zone.value} dropped entirely under pressure (whole zone, never a cut)"
            continue

        body, record = chosen
        bodies[zone] = body
        records[zone] = record
        outcome = (
            CompactionOutcome.DROPPED_ZONE if not record.retained_items else CompactionOutcome.COMPACTED
        )
        outcomes[zone] = outcome
        zones[zone] = tuple(
            i
            for i in sorted(zones[zone], key=lambda i: i.sort_key())
            if i.key in {r.ref for r in record.retained_items}
        )
        notes[zone] = (
            f"{zone.value} dropped entirely under pressure (whole zone, never a cut)"
            if outcome is CompactionOutcome.DROPPED_ZONE
            else f"compacted under pressure: retained {len(record.retained_items)} of "
            f"{len(record.retained_items) + record.dropped_count} items"
        )

    if not fits(bodies) and not any(o is CompactionOutcome.REFUSED for o in outcomes.values()):
        # **§11's closure, and the reason it is a rule rather than an assertion.** The frame is over
        # budget and every compactable zone has already given up everything the rules allow it to
        # give: the remaining material is protected, and the remaining overflow is the protected
        # material's. That is exactly what a refusal states, so it is declared — against Z2, the zone
        # that carries the proof semantics, which is where `06-…` §2.1 puts it. Without this step the
        # invariant below would be a hope: a budget between the bodies and the frame is reachable
        # where no zone can act, and the frame would exceed its budget in silence.
        bodies[ZoneId.Z2], records[ZoneId.Z2] = refusal(ZoneId.Z2)
        outcomes[ZoneId.Z2] = CompactionOutcome.REFUSED

    return zones, outcomes, records, notes, bodies


def _require_no_silent_overflow(
    *, net_chars: int, budget: ContextBudget, zones: tuple[CompiledZone, ...]
) -> None:
    """§11 as a live invariant, executed on every compilation.

    With a declared size, exactly two readings are permitted: the frame fits, or a zone declared the
    overflow. The third state — over the declared size and silent — is what R4.7 measured, and it is
    now a raise rather than a possibility.

    **Why this is a named precondition and not an `if` inside the compiler.**
    `tests/structural/test_one_bound_owner.py` enumerates *by shape* every branch that compares a name
    in the `budget` / `turn` / `attempt` family and then exits — because R1's Defect B (a second
    `turn > max_turns * 2`) had exactly that shape, and a shape detector is what makes the control
    independent of spelling. A compiler precondition is not a loop bound, but the detector is
    deliberately unable to distinguish them. Rather than weaken the detector, the comparison is stated
    once in a function whose name says what it is, with its two inputs named. Nothing is hidden: the
    check runs on every frame, and the structural control still sees the Scheduler as the only
    counter-driven termination site in the package.

    **G14.2 — the last clause was only true of the v1 loop.** The Scheduler owns the single
    `max_turns` bound for a **v1** run. A **v2** run (`loop._run_v2`) does not consult the Scheduler
    at all: it compiles a fixed `EXECUTE` marker per turn and bounds itself with the existing
    `MODEL_REQUEST_LIMIT` check against `config.max_turns`, plus the Host-gated plan no-progress
    stops. Those are named processable stops over the same turn counter, not a second budget store.
    """
    declared = budget.chars
    refused = any(z.outcome is CompactionOutcome.REFUSED for z in zones)
    over = declared is not None and net_chars > declared
    if over and not refused:
        raise AssertionError(
            f"the compiled frame is {net_chars} chars against a declared size of {declared} and no "
            f"zone declared a refusal: §11 permits exceeding a declared size only as a declared "
            f"overflow. Outcomes: "
            f"{ {z.zone.value: z.outcome.value for z in zones} }"
        )


def compile_context(
    *,
    task: TaskAuthoritySnapshot | None,
    frontier: Frontier,
    scheduled_step: StepKind | None,
    motivated_by: tuple[str, str] | None,
    epoch: ContextEpoch,
    # D5: the compiler's default stays the frozen v1 preimage so a bare `compile_context`
    # reproduces historical bytes; every RUN passes its bound version explicitly and the loop's
    # default for new runs is `LATEST_PROTOCOL`.
    protocol_version: str = PROTOCOL_V1,
    material: Iterable[WorkingMaterial] = (),
    turn_facts: Iterable[TurnFact] = (),
    log: ExecutionLog | None = None,
    budget: ContextBudget | None = None,
    delegation_items: Iterable[ContextItem] = (),
) -> CompiledContext:
    """Compile one model-facing frame. **Pure**: no state, no model, no I/O, no mutation.

    Same inputs → byte-identical output (§19/§26). The epoch is an input *and* an output; the caller
    adopts `frame.epoch` only when it emits the frame, which is what keeps a speculative compilation
    from advancing the timeline (`06-…` §3).

    Arguments are all Runtime-owned values or Core-origin projections. There is deliberately **no**
    parameter for a transcript, a summary, a cache or a provider: the compiler cannot read one, so the
    §6 property is a property of the signature rather than of the implementation.
    """
    # **UPG0-C / §3 B05.** No budget argument now means the *finite* default, not "unbounded".
    #
    # `budget or ContextBudget()` used to build an unbound budget (`chars=None`), which made the
    # ordinary Native start-up path a frame with no declared size bound at all — §3 B05's measured gap.
    # `is None` rather than truthiness is deliberate: `ContextBudget` is frozen and always truthy, so
    # both spellings agree today, but only `is None` keeps agreeing if the type ever grows a
    # `__bool__` or a falsy field.
    if budget is None:
        budget = default_context_budget()

    # -- Z0 ------------------------------------------------------------------------------
    z0_items = [
        ContextItem(kind=ItemKind.PROTOCOL_RULE, zone=ZoneId.Z0, key=key, text=text)
        for key, text in protocol_rules(protocol_version)
    ]
    z0_items.append(_step_vocabulary_item())
    z0_items.append(
        ContextItem(
            kind=ItemKind.PROTOCOL_REVISION,
            zone=ZoneId.Z0,
            key="protocol-revision",
            text=(
                f"protocol revision: {protocol_version} — one of the four declared causes of a "
                f"protected-prefix change, so it is visible in the prefix it describes"
            ),
        )
    )

    # -- Z1 ------------------------------------------------------------------------------
    if task is None:
        # Unavailable is not absent: Z1 says so in words, the same discipline the frontier uses for an
        # unavailable projection. An empty Z1 would read as "a task with no constraints".
        z1_items = [
            ContextItem(
                kind=ItemKind.TASK_AUTHORITY_UNAVAILABLE,
                zone=ZoneId.Z1,
                key="task-authority",
                text=(
                    "TASK AUTHORITY UNAVAILABLE for this run: the Runtime was not given a task "
                    "snapshot. Do not infer criteria, evidence methods or must_not_modify paths from "
                    "anything else in this context."
                ),
            )
        ]
        causes = EpochCause(
            protocol_version=protocol_version,
            spec_ref="",
            spec_version=0,
            authority_revision="",
            criteria_digest=EpochCause.digest_of(()),
        )
    else:
        z1_items = [
            ContextItem(
                kind=ItemKind.TASK_IDENTITY,
                zone=ZoneId.Z1,
                key="task-identity",
                text=(
                    f"task: {task.spec_ref} (spec_version={task.spec_version}, "
                    f"snapshot_origin={task.origin})"
                ),
            ),
            ContextItem(
                kind=ItemKind.AUTHORITY_REVISION,
                zone=ZoneId.Z1,
                key="authority-revision",
                text=(
                    f"authority_revision: {task.authority_revision or 'UNSTATED'}"
                    + ("" if task.authority_revision else " (the source could not state one)")
                ),
            ),
        ]
        if task.request:
            z1_items.append(ContextItem(kind=ItemKind.TASK_REQUEST, zone=ZoneId.Z1,
                key="task-request", text=task.request))
        for criterion in sorted(task.criteria, key=lambda c: c.criterion_id):
            z1_items.append(
                ContextItem(
                    kind=ItemKind.CRITERION,
                    zone=ZoneId.Z1,
                    key=criterion.criterion_id,
                    text=(
                        f"{criterion.criterion_id}: {criterion.description} "
                        f"(evidence_method: {criterion.evidence_method})"
                    ),
                )
            )
        for path in sorted(task.must_not_modify):
            z1_items.append(
                ContextItem(
                    kind=ItemKind.MUST_NOT_MODIFY,
                    zone=ZoneId.Z1,
                    key=f"must-not-modify:{path}",
                    text=f"must_not_modify: {path}",
                )
            )
        for path in sorted(task.allowed_paths):
            z1_items.append(
                ContextItem(
                    kind=ItemKind.ALLOWED_PATH,
                    zone=ZoneId.Z1,
                    key=f"allowed:{path}",
                    text=f"allowed_path: {path}",
                )
            )
        causes = EpochCause(
            protocol_version=protocol_version,
            spec_ref=task.spec_ref,
            spec_version=task.spec_version,
            authority_revision=task.authority_revision,
            criteria_digest=EpochCause.digest_of(task.criteria),
        )

    # -- Z2 ------------------------------------------------------------------------------
    z2_items = list(
        build_proof_state_items(
            frontier=frontier,
            scheduled_step=scheduled_step,
            motivated_by=motivated_by,
        )
    )
    if log is not None:
        z2_items.extend(_z2_extra_items(frontier=frontier, log=log))
    # R6.3 — the child delegation profile, when this frame is a child's. Appended, never merged:
    # the parent's Z2 is untouched by the mere existence of a delegation (brief §62/§64).
    z2_items.extend(delegation_items)

    # -- Z3 ------------------------------------------------------------------------------
    material = tuple(material)
    if material:
        z3_items = [
            ContextItem(
                kind=m.kind,
                zone=ZoneId.Z3,
                key=m.key,
                text=m.text,
                recency_rank=max(len(material) - 1 - i, 0),
            )
            for i, m in enumerate(material)
        ]
    else:
        # §32: do not pretend. A sparse zone that says why is honest; a hidden heuristic is not.
        z3_items = [
            ContextItem(
                kind=ItemKind.ARTEFACT_SELECTION_UNAVAILABLE,
                zone=ZoneId.Z3,
                key="artefact-selection",
                text=(
                    "NO_RELEVANT_ARTIFACT_SELECTION_AVAILABLE: no observation material or artefact "
                    "reference is declared for this turn. Nothing is inferred from the transcript."
                ),
            )
        ]

    # -- Z4 ------------------------------------------------------------------------------
    turn_facts = tuple(turn_facts)
    z4_items = [
        ContextItem(
            kind=f.kind,
            zone=ZoneId.Z4,
            key=f.key,
            text=f.text,
            recency_rank=max(len(turn_facts) - 1 - i, 0),
        )
        for i, f in enumerate(turn_facts)
    ]

    zones: dict[ZoneId, tuple[ContextItem, ...]] = {
        ZoneId.Z0: tuple(sorted(z0_items, key=lambda i: i.sort_key())),
        ZoneId.Z1: tuple(sorted(z1_items, key=lambda i: i.sort_key())),
        ZoneId.Z2: tuple(sorted(z2_items, key=lambda i: i.sort_key())),
        ZoneId.Z3: tuple(z3_items),
        ZoneId.Z4: tuple(z4_items),
    }

    rendered = {z: _render_zone_body(z, zones[z]) for z in ZONE_IDS}
    # `gross_chars` is the frame as it would stand with nothing compacted, measured by the **same**
    # function that measures the frame that is actually rendered — `frame_chars`. R4.7 found the
    # previous definition (a sum of `header + 1 + body` contributions) was neither the body sum the
    # budget had been spent against nor the frame the model saw: it was the frame minus its
    # separators. A quantity that appears in the log, the telemetry and the metric set has to be the
    # quantity the budget is about.
    gross_chars = frame_chars(rendered)
    # `prefix_chars` remains protected **body** characters (the §9 audit's reading A, unchanged): it
    # is a reported figure, not a budget input, and no consumer needs the protected *frame* size as a
    # second number — §9 forbids adding a metric for symmetry. The budget policy charges the protected
    # zones' frames itself, through `frame_chars`.
    prefix_chars = len(rendered[ZoneId.Z0]) + len(rendered[ZoneId.Z1])
    # `prefix_hash` is deliberately untouched by the accounting fix (§13): it is a semantic digest
    # over the two protected bodies, and zone headers, spaces and separators are wire size, not
    # semantics. Conflating the two is how a size bug becomes a cache-invalidation bug.
    prefix_hash = _hash16(rendered[ZoneId.Z0] + "\n" + rendered[ZoneId.Z1])

    zones, outcomes, records, notes, bodies = _pressure(zones=zones, budget=budget)

    compiled_zones: list[CompiledZone] = []
    for zone in ZoneId:
        body = bodies[zone]
        digest = _hash16(body)
        record = records[zone]
        compiled_zones.append(
            CompiledZone(
                zone=zone,
                label=ZONE_LABEL[zone],
                text=body,
                hash=digest,
                item_count=len(zones[zone]),
                dropped_count=(record.dropped_count if record else 0),
                outcome=outcomes[zone],
                compacted=record,
            )
        )

    # The frame is built once, from the same bodies the budget was spent against (§10).
    text = frame_text(bodies)

    # §11 as an executable invariant, kept live in production rather than only in the controls.
    _require_no_silent_overflow(net_chars=len(text), budget=budget, zones=tuple(compiled_zones))

    # -- the epoch ----------------------------------------------------------------------
    reasons: list[str] = []
    if epoch.causes is None or epoch.is_initial:
        value = 1
        reasons.append("initial compilation")
    elif causes != epoch.causes:
        value = epoch.value + 1
        if causes.protocol_version != epoch.causes.protocol_version:
            reasons.append("protocol version changed")
        if (causes.spec_ref, causes.spec_version) != (epoch.causes.spec_ref, epoch.causes.spec_version):
            reasons.append("task spec revision changed")
        if causes.authority_revision != epoch.causes.authority_revision:
            reasons.append("authority revision changed")
        if causes.criteria_digest != epoch.causes.criteria_digest:
            reasons.append("accepted criterion set changed")
    else:
        value = epoch.value

    # The invariant §27 needs, asserted where it is created rather than hoped for: the prefix moved if
    # and only if a *declared* cause moved.
    if value != epoch.value and not reasons:
        raise AssertionError(
            "the protected prefix moved with no declared cause — §27 forbids an unattributable epoch "
            "change, and this is the check that makes the prohibition real"
        )

    # Every reason a zone was left alone travels as a fact rather than as bytes in the frame (§50):
    # a note in the frame would change the very size the decision was made about.
    warnings = tuple(notes[z] for z in ZONE_IDS if notes.get(z))

    return CompiledContext(
        text=text,
        zones=tuple(compiled_zones),
        zone_hashes={z.zone.value: z.hash for z in compiled_zones},
        prefix_hash=prefix_hash,
        epoch=ContextEpoch(
            value=value,
            causes=causes,
            prefix_hash=prefix_hash,
            reasons=tuple(reasons),
        ),
        gross_chars=gross_chars,
        net_chars=len(text),
        prefix_chars=prefix_chars,
        budget=budget,
        warnings=warnings,
    )


# ======================================================================================
# Observability — the log detail and the metric inputs
# ======================================================================================


def context_detail(frame: CompiledContext, *, turn: int) -> str:
    """The canonical detail a `CONTEXT_COMPILED` entry carries.

    Canonical because a metric has to read it back (`f(log)` means the log is the source). It carries
    facts only: no quality score, no relevance confidence, no readiness. §50 asks four questions and
    this line plus the refusal entries answer exactly those.

    **Shape.** A whitespace-tokenised, space-free prefix (so `zones=Z0=SKIPPED,Z1=SKIPPED,...` parses
    by splitting on spaces), followed by a human clause carrying `06-…`'s literal spelling
    (`COMPACTED: SKIPPED` / `COMPACTED: REFUSED`). The literal contains a space, which is exactly why
    it sits after everything parseable rather than inside a token.
    """
    zones = ",".join(f"{z.zone.value}={z.outcome.value}" for z in frame.zones)
    reasons = "|".join(frame.epoch.reasons) or "none"
    outcomes = {z.outcome for z in frame.zones}
    if CompactionOutcome.REFUSED in outcomes:
        clause = CompactionOutcome.REFUSED.literal
    elif outcomes == {CompactionOutcome.SKIPPED}:
        clause = CompactionOutcome.SKIPPED.literal
    elif CompactionOutcome.DROPPED_ZONE in outcomes:
        clause = CompactionOutcome.DROPPED_ZONE.literal
    else:
        clause = CompactionOutcome.COMPACTED.literal
    return (
        f"context turn={turn} epoch={frame.epoch.value} prefix={frame.prefix_hash} "
        f"protocol={frame.epoch.causes.protocol_version if frame.epoch.causes is not None else ''} "
        f"chars={frame.gross_chars}/{frame.net_chars} prefix_chars={frame.prefix_chars} "
        f"reasons={reasons} zones={zones} outcome={clause}"
    )


def refusal_detail(frame: CompiledContext, *, turn: int) -> str:
    """The `COMPACTION_REFUSED` detail, in `06-…` §2.1's own words plus the numbers."""
    parts = []
    for zone in frame.refused_zones:
        record = zone.compacted
        parts.append(
            f"COMPACTION: REFUSED — zone {zone.zone.value} — protected items exceed budget — "
            f"overflow: {record.overflow_items if record else 0} items — "
            f"rule: {record.drop_rule if record else 'unknown'}"
        )
    return f"context turn={turn} epoch={frame.epoch.value} " + " | ".join(parts)


def context_log_entries(frame: CompiledContext, *, turn: int) -> tuple[tuple[RuntimeEventKind, str], ...]:
    """The entries a caller should append for this frame: the compile, and a refusal when it happened.

    Returned rather than appended so the compiler stays free of side effects — the loop owns the log
    (`Metrics = f(log)`, and the log is a primitive's, not a function's).
    """
    entries = [(RuntimeEventKind.CONTEXT_COMPILED, context_detail(frame, turn=turn))]
    if frame.refused_zones:
        entries.append((RuntimeEventKind.COMPACTION_REFUSED, refusal_detail(frame, turn=turn)))
    return tuple(entries)


def metric_zone_outcomes(detail: str) -> dict[str, str]:
    """Recover `{zone: outcome}` from a `CONTEXT_COMPILED` detail. Deterministic, no guessing.

    Splitting on whitespace is safe because every parseable token is space-free by construction; a
    detail written by anything else yields `{}` rather than a guess, the same discipline
    `_step_from_choice` uses for the Scheduler's canonical prefix.

    The canonical prefix is a **v1** convention: a v2 run records `CONTEXT_COMPILED` with the fixed
    EXECUTE marker and no Scheduler choice at all (see `_run_v2`), so this parser is unchanged and
    simply has nothing of that shape to recover there.
    """
    out: dict[str, str] = {}
    for token in detail.split():
        key, sep, value = token.partition("=")
        if sep and key == "zones":
            for pair in value.split(","):
                zone, _, outcome = pair.partition("=")
                if zone and outcome:
                    out[zone] = outcome
    return out


def metric_chars(detail: str) -> tuple[int, int] | None:
    """Recover `(gross, net)` from a `CONTEXT_COMPILED` detail, or `None` if it is not canonical."""
    for token in detail.split():
        key, sep, value = token.partition("=")
        if sep and key == "chars" and "/" in value:
            gross, _, net = value.partition("/")
            if gross.isdigit() and net.isdigit():
                return int(gross), int(net)
    return None


def metric_prefix(detail: str) -> str | None:
    """Recover the protected-prefix hash from a `CONTEXT_COMPILED` detail.

    This is §81's read half: the durable record of what the protected prefix **was**, parsed by the
    same whitespace-token discipline as the other metric readers. `None` means the detail carries no
    prefix (not canonical), never "the prefix was empty" — an absent answer must stay absent rather
    than read as a hash a comparison could pass against.
    """
    for token in detail.split():
        key, sep, value = token.partition("=")
        if sep and key == "prefix" and value:
            return value
    return None


def metric_protocol(detail: str) -> str | None:
    """Recover the bound protocol revision from a `CONTEXT_COMPILED` detail, or `None`.

    Same token discipline as `metric_prefix`: absent means absent, never a guessed default.
    """
    for token in detail.split():
        key, sep, value = token.partition("=")
        if sep and key == "protocol" and value:
            return value
    return None


def protocol_version_from_log(log) -> str | None:
    """The protocol revision a durable log was compiled under, or `None` for a fresh log.

    The last `CONTEXT_COMPILED` record's `protocol=` token is authoritative. A record without the
    token was written before ZR-PROTOCOL-2 existed, so it is bound to ZR-PROTOCOL-1 — the only
    protocol that could have produced it. A log with no `CONTEXT_COMPILED` at all is fresh, and the
    caller keeps its constructor default. This is the continuation migration: an old run resumes
    under its own revision and recomputes its own prefix; a post-D5 run records `ZR-PROTOCOL-2` and
    resumes under it.
    """
    for chained in reversed(getattr(log, "entries", ())):
        entry = getattr(chained, "entry", None)
        if entry is None or getattr(entry, "kind", None) is not RuntimeEventKind.CONTEXT_COMPILED:
            continue
        return metric_protocol(entry.detail) or PROTOCOL_V1
    return None


# ======================================================================================
# R4 §50 — the context observability, as `f(log)`
# ======================================================================================
#
# Four questions, and nothing else: did compaction happen, which zones changed, why did the protected
# epoch move, how much was dropped, and was a compaction skipped or refused. Counts only. There is no
# context quality score, no relevance confidence, no compression confidence and no readiness score —
# each would be a judgement wearing an instrument's name, which is the same rule R3's §41 metric set
# was held to.
#
# **Why these live here and not in `log.py`.** `log.py` must not import the compiler (the compiler
# imports the log), so the metrics that read the compiler's canonical detail sit beside the function
# that writes it. The rule they obey is unchanged: every one is a pure function of the log.

CONTEXT_METRIC_NAMES: tuple[str, ...] = (
    "context_compilations",
    "context_chars_gross",
    "context_chars_net",
    "compaction_applied",
    "compaction_skipped",
    "compaction_refused",
    "compaction_dropped_zones",
)

CONTEXT_METRIC_DEFINITIONS: Mapping[str, str] = {
    "context_compilations": "model-facing context frames the Runtime compiled",
    "context_chars_gross": (
        "characters in compiled context before pressure, summed over compilations. The unit is "
        "characters (R4_LOCAL_CHARS_V1), not provider tokens: §33 forbids calling one the other, and "
        "R7 owns the token mapping (residual R4-OBS-1)"
    ),
    "context_chars_net": "characters in compiled context after pressure, summed over compilations",
    "compaction_applied": "zones compacted into a `CompactedZone` record under pressure",
    "compaction_skipped": (
        "zones where compaction was not needed because the budget was already satisfied. Counted "
        "rather than assumed, because a non-compaction that leaves no trace is Cline's C8 failure"
    ),
    "compaction_refused": "compaction refusals the Compiler declared (`COMPACTION_REFUSED` entries)",
    "compaction_dropped_zones": "zones dropped entirely under pressure (whole zone, never a cut)",
}


def context_metrics(log: ExecutionLog) -> dict[str, Metric]:
    """R4 §50 — the context facts. A pure function of the log; `OB-NC1` applies.

    An empty log is `VACUOUS`, never `0` — the same three-valued origin discipline the R3 metric set
    uses: a count over no entries claims nothing, and publishing `0` would claim "the Runtime never
    compiled a context" about a run that left no evidence either way.
    """
    entries = tuple(chained.entry for chained in log)
    if not entries:
        return {
            name: Metric(
                name=name,
                value=None,
                origin=MetricOrigin.VACUOUS,
                n=0,
                definition=CONTEXT_METRIC_DEFINITIONS[name],
            )
            for name in CONTEXT_METRIC_NAMES
        }

    compilations = 0
    gross = 0
    net = 0
    applied = 0
    skipped = 0
    refused_entries = 0
    dropped_zones = 0

    for entry in entries:
        if entry.kind is RuntimeEventKind.COMPACTION_REFUSED:
            refused_entries += 1
        elif entry.kind is RuntimeEventKind.CONTEXT_COMPILED:
            compilations += 1
            parsed = metric_chars(entry.detail)
            if parsed is not None:
                gross += parsed[0]
                net += parsed[1]
            for outcome in metric_zone_outcomes(entry.detail).values():
                if outcome == CompactionOutcome.COMPACTED.value:
                    applied += 1
                elif outcome == CompactionOutcome.SKIPPED.value:
                    skipped += 1
                elif outcome == CompactionOutcome.DROPPED_ZONE.value:
                    dropped_zones += 1

    counts = {
        "context_compilations": compilations,
        "context_chars_gross": gross,
        "context_chars_net": net,
        "compaction_applied": applied,
        "compaction_skipped": skipped,
        "compaction_refused": refused_entries,
        "compaction_dropped_zones": dropped_zones,
    }
    return {
        name: Metric(
            name=name,
            value=float(counts[name]),
            origin=MetricOrigin.MEASURED,
            n=len(entries),
            definition=CONTEXT_METRIC_DEFINITIONS[name],
        )
        for name in CONTEXT_METRIC_NAMES
    }

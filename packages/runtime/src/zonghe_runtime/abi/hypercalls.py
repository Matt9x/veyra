"""The **five** hypercalls of `ZR-ABI/0.3` — declared in full, implemented as far as each round needs.

`12-ZR-ABI.md` §4.2 fixed the surface at six under `ZR-ABI/0.2`. **R9 C2-R0 removes the sixth**:
`record_event` is gone from ABI/0.3. Its absence is the security property, not a convenience — the
operation admitted a Guest frame naming any of Core's 23 `EventKind`s, with no allow-list anywhere in
either repository, and a forged `CRITERION_ACCEPTED` permanently wedged authority derivation for the
whole task. See `ABI_0_2_RECORD_EVENT_AUTHORITY_INJECTION_FINDING` (Core
`docs/r9/R9-C2R0-ABI-0.2-RECORD-EVENT-AUTHORITY-FINDING.md`) and the Runtime's measured table
`docs/r9/R9-C2R0-SEMANTIC-ADMISSION-TABLE.md`, which found **zero** surviving Guest-originated
Core-durable fact classes — the operation had no subject to carry even before the authority question.

The owner's §4 ruling still stands on what this module is:

    "ZR-ABI is the architectural boundary. R1 only implements the minimum test-side
     contract slice necessary for B1 and B5. Do NOT create all six production hypercalls
     merely because the schema exists."

So this module *declares* the closed surface (which `ABI-NC1` proves) and defines the request/response
shapes the Runtime consumes. Declaring and implementing are different acts and the difference stays
visible.

**What did not change.** `RuntimeEventKind` remains the Runtime's own telemetry vocabulary — it is what
`LogEntry.kind` is and what `durability.py` persists. It is **Runtime-local**, it is not and never was
Core's vocabulary, and it is no longer the type of any signed request field. Runtime telemetry
durability is untouched by this round.
"""

from __future__ import annotations

from enum import Enum
from typing import Annotated, Literal

import posixpath

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

Opaque = Annotated[str, StringConstraints(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9._:\-]+$")]

#: A **workspace-relative POSIX path** reported as an execution fact (``src/app.py``).
#:
#: Deliberately wider than :data:`Opaque`: a settlement names what execution produced, and
#: real files live in directories, so ``/`` must be expressible. It stays strictly narrower
#: than a filesystem path -- no backslash, no drive letter, no leading slash, no traversal --
#: because Core re-derives the locators against ITS OWN workspace and refuses anything that is
#: not a portable statement about that workspace (``veritas/settlement_seam.py``
#: ``_portable_relative_path``). Keeping the two constraints aligned at the ABI boundary means
#: a malformed path is refused where it is written, instead of crashing the settlement later.
AffectedPath = Annotated[str, StringConstraints(min_length=1, max_length=200,
    pattern=r"^[A-Za-z0-9._\-]+(/[A-Za-z0-9._\-]+)*$")]


class Hypercall(str, Enum):
    """The closed surface. **Five members of `ZR-ABI/0.3`; a sixth is a version bump (`ABI-NC1`).**

    `RECORD_EVENT` was the ABI/0.2 sixth. It is removed rather than deprecated, because ABI/0.2 is
    historical evidence and not a production compatibility mode: a dormant member here would be a
    compatibility mode that someone later mistakes for a guarantee.
    """

    OPEN_RUN = "open_run"
    AUTHORIZE_ACTION = "authorize_action"
    VIEW = "view"
    #: R9 C2-R2B — ABI/0.4 = ABI/0.3's five + this one effect-settlement operation. It
    #: reports the outcome of an ALREADY-AUTHORIZED invocation onto Core's extracted
    #: settlement seam; it carries no criterion, no evidence record, and no verdict.
    SETTLE_EFFECT = "settle_effect"
    PROPOSE_FINISH = "propose_finish"
    LEASE = "lease"


#: `ZR-ABI/0.2`'s six, kept as historical record and used by nothing. The Runtime's `Hypercall` enum
#: must never grow a member from this tuple; `tests/contract/test_r9_c2r0_semantic_admission.py` asserts
#: both that the tuple is intact and that the live enum is disjoint from it.
HISTORICAL_HYPERCALLS_0_2: tuple[str, ...] = (
    "open_run",
    "view",
    "authorize_action",
    "record_event",
    "propose_finish",
    "lease",
)


#: Which hypercalls are implemented. The rest are declared for the versioned schema but have no
#: code path. Recording this set is how "we did not build the whole ABI" is *checkable* rather
#: than merely claimed.
#:
#: R2 moved `AUTHORIZE_ACTION` here and left `LEASE` deferred; R5 implemented `LEASE`, so the set is
#: now the whole enum — and R9 C2-R0 removed `RECORD_EVENT` from the enum, so `IMPLEMENTED_HYPERCALLS`
#: is the whole five-member surface. A hypercall cannot be "implemented" in this set without a
#: reachable path: the declaration is a claim and the R2.2 red control is its check.
IMPLEMENTED_HYPERCALLS: frozenset[Hypercall] = frozenset(
    {
        Hypercall.OPEN_RUN,
        Hypercall.AUTHORIZE_ACTION,
        Hypercall.VIEW,
        Hypercall.SETTLE_EFFECT,
        Hypercall.PROPOSE_FINISH,
        Hypercall.LEASE,
    }
)

#: Historical name, retained so R1's records and controls keep resolving. Identical set.
#:
#: R9 C2-R0 note: `R9-CONFORMANCE-MATRIX.md` recorded that this constant had *become* the whole enum
#: and therefore stopped carrying information — the R1 slice's distinction is retired here for exactly
#: that reason, and the name survives only as an alias because R1's qualification records cite it.
R1_IMPLEMENTED_HYPERCALLS: frozenset[Hypercall] = IMPLEMENTED_HYPERCALLS

#: Declared and **not** implemented. R5 moved `LEASE` out of this set, so it is **empty** —
#: and that is a fact worth recording rather than a set quietly becoming vacuous. The property the
#: control below it asserts is the *disjointness and totality* of the two sets (declaring and
#: implementing are different acts, and the difference stays visible); whether the deferred set has
#: members is a statement about how much of the declared surface is real, and today the answer is
#: "all of it".
DEFERRED_HYPERCALLS: frozenset[Hypercall] = frozenset()

#: Historical name, retained for R1's records.
R1_DEFERRED_HYPERCALLS: frozenset[Hypercall] = frozenset(
    {Hypercall.AUTHORIZE_ACTION, Hypercall.LEASE}
)


# ======================================================================================
# 1. open_run — REQUEST → admitted RECEIPT | refusal
# ======================================================================================


class OpenRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    spec_ref: Opaque
    #: Idempotency key: a replayed open_run with the same key must not open two runs.
    idempotency_key: Opaque


class OpenRunResult(BaseModel):
    """A RECEIPT-shaped result. Records that admission happened; carries no authority.

    `admitted` is `bool` (R9 C3-A): the real peer answers a re-open of an already-open
    run with `admitted: false` and the CURRENT epoch — the honest, idempotent receipt a
    resume needs. A `Literal[True]` here forced every re-open into the refusal path, which
    made recovery over the real wire impossible; the receipt now says exactly what the
    peer said.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: Opaque
    authority_epoch: Annotated[int, Field(ge=0)]
    admitted: bool = True


# ======================================================================================
# 2. authorize_action — REQUEST → ALLOW | DENY | REQUIRE_HUMAN
#    Declared; R1 does not implement it (R2 owns the action lifecycle).
# ======================================================================================


class AuthorizeActionRequest(BaseModel):
    """R2 — the Runtime asks whether one **exact action attempt** may execute.

    The signed R1 shape (`invocation_id`, `action`, `args_digest`) is kept and **extended with the
    binding fields R2's §11 requires**, because §11's whole attack surface is "a valid
    authorization for `tool X(args A)` must not authorise `tool X(args B)`" — and that cannot be
    defended without the request stating what body it is asking about in a form Core can bind to.

    Three fields answer §27's *"at minimum record"* on the **request** side, so the reply has
    something to be bound to:

      - `binding_digest` — the digest over the exact body (tool + args). Core echoes this into its
        decision, which is what makes the binding checkable at start time rather than assumed.
      - `authority_epoch` — carried in the envelope (pre-parse, `12-ZR-ABI.md` §3.1), not here.
      - `effect_class` — the class the **registration** declared. Sent so Core can apply its own
        policy; **not** a model-supplied value (§9).

    `effect_class` is a plain `str` at the wire, deliberately: Core owns the vocabulary, and a
    Runtime-side enum on the boundary would be the fork §9 forbids. The envelope stays closed
    (`extra="forbid"`), so this is a versioned shape addition, not a bag.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    invocation_id: Opaque
    action: Opaque
    args_digest: Opaque
    #: The digest over (tool_id, args_digest). Core binds its decision to this.
    binding_digest: Opaque = ""
    #: The effect class the tool registration declared (§9). A string, not an enum: Core owns the
    #: vocabulary and a Runtime enum here would be the competing taxonomy §9 forbids.
    effect_class: str = ""


class AuthorizationOutcome(str, Enum):
    """The authorization verdict. Closed, and none of the members is a completion.

    `REQUIRE_HUMAN` is kept distinct from `DENY` because they are different situations: a denial
    is settled, a human requirement is pending. Collapsing them would make "we could proceed with
    a person" indistinguishable from "we may not proceed", which is the distinction D2a draws for
    cancellation and §20 draws for undeclared effects.
    """

    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_HUMAN = "REQUIRE_HUMAN"


class AuthorizeActionResult(BaseModel):
    """A `RECEIPT`-class answer about one exact attempt, bound to what it permits.

    §27 requires the provenance, and each field here is one of its three:

      - `decided_under_authority_epoch` — the revision the decision was made under. Checked again
        at start time (§28), so an authorize→start window that spans an authority change is
        detected rather than trusted.
      - `binding_digest` — **echoed from the request**. Core does not invent it; it states which
        body it is answering about. The start-time check compares it against the attempt's own
        digest, so a reply about a different body is unusable.
      - `decision` — the outcome itself.

    `origin` is a fixed literal rather than a parameter, so a Runtime-constructed result cannot
    claim Core provenance (`RECEIPT` is a Core-only class in `envelope.py`).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    invocation_id: Opaque
    outcome: AuthorizationOutcome
    reason: str = ""
    #: The authority revision this decision was made under. R2 addition (§27/§28).
    decided_under_authority_epoch: Annotated[int, Field(ge=0)] = 0
    #: Echoed from the request: which exact body this answer is about. R2 addition (§11).
    binding_digest: Opaque = ""
    #: Fixed. Not a parameter, so provenance cannot be mislabelled by a caller.
    origin: Literal["CORE"] = "CORE"


# ======================================================================================
# 3. settle_effect — R9 C2-R2B. The ABI/0.4 addition: report the outcome of an
#    ALREADY-AUTHORIZED invocation onto Core's settlement seam.
# ======================================================================================


class SettleEffectRequest(BaseModel):
    """The execution FACTS of one already-authorized invocation — nothing authoritative.

    The field set mirrors Core's own `SettledEffect` seam model exactly. Every field is a
    raw fact of what execution produced: identity Core can bind to the authorization it
    recorded at `authorize_action` time, plus the raw outcome and the workspace-relative
    paths the effect is reported to have touched. Core re-observes those paths in its own
    workspace and derives the locators itself — **a hash, a locator, a criterion id, an
    `EvidenceRecord` or a verdict has no field here and never will**: those are Core-owned
    semantics (the C2-R1 contract's invariant), and `extra="forbid"` makes them
    unrepresentable rather than refused.

    `outcome` is a plain `str` carrying Core's own status vocabulary
    (`SUCCEEDED | FAILED | OUTCOME_UNKNOWN`); a Runtime-side enum here would be a
    competing taxonomy for a vocabulary Core owns.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    invocation_id: Opaque
    tool: Opaque
    effect_class: str = ""
    args_digest: Opaque = ""
    #: The digest over (tool, args_digest) — the same value `authorize_action` bound. Core
    #: re-derives it at the settlement door; a settlement whose binding does not bind its
    #: body is refused, not stored.
    binding_digest: Opaque = ""
    outcome: str
    affected_paths: tuple[AffectedPath, ...] = ()
    error_class: str | None = None

    @field_validator("affected_paths")
    @classmethod
    def _paths_are_portable_and_contained(cls, values):
        """The same containment rule Core applies at the settlement door.

        The charset pattern above already refuses backslashes, drive letters and a leading
        slash. What it cannot express (this validator uses Python, not a regex engine with
        look-around) is that no path may climb out of the workspace: Core normalizes each
        path with `posixpath.normpath` and refuses `.`, `..` and anything starting
        `../`. Refusing those HERE means a malformed path is an ABI refusal at the writer,
        rather than a Core refusal that surfaces as an unknown settlement halfway through a
        run.
        """
        for raw in values:
            normalized = posixpath.normpath(raw)
            if normalized in (".", "..") or normalized.startswith("../"):
                raise ValueError(f"affected path {raw!r} escapes the workspace")
        return values


class SettleEffectResult(BaseModel):
    """Core's settlement answer. **A locator here is descriptive output, not authority.**

    Exactly the fields Core's settlement seam signs — no PASS, no DONE, no criterion
    admission, no evidence id. Whether the run completes stays Core's and single.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    invocation_id: Opaque
    #: Core's settlement lifecycle state (`SETTLED` / `AWAITING_HUMAN`) — Core's vocabulary.
    settlement_state: str
    #: Core's settlement conclusion (`applied` / `not_applied` / `OUTCOME_UNKNOWN`).
    outcome: str
    #: Locators CORE derived from what CORE verified in its own workspace. Descriptive.
    locators: tuple[str, ...] = ()
    #: True when this is a recognized replay of an identical settlement: the same answer
    #: returned again, with no second Observation and no second effect.
    idempotent: bool = False
    decided_under_authority_epoch: Annotated[int, Field(ge=0)] = 0


# ======================================================================================
# 4. record_event — **REMOVED FROM ABI/0.3**. See below; nothing here is on the wire.
# ======================================================================================
#
# `RuntimeEventKind` **stays**. It is not the signed durable vocabulary and it never successfully was:
# its 18 members have a measured **zero** intersection with Core's 23 `EventKind` members, which is the
# original `CONTRACT_GAP-R9-3`. What it *is*: the Runtime's own telemetry vocabulary, the type of
# `LogEntry.kind` (`runtime/log.py:158`), persisted by the Runtime's own store
# (`runtime/durability.py:451-489`, SQLite under `<ZONGHE_RUN_HOME>/<run_id>/run.db`) and read back by
# the Runtime's own frontier, recovery, delegation and context layers. Every kind below has a live
# Runtime producer and a live Runtime consumer; **none of them ever had a Core consumer**, which is
# precisely why forwarding them across the boundary was never a working design.
#
# `RecordEventRequest` and `RecordEventResult` are **deleted**, not deprecated. They were the signed
# shape that made a Guest frame able to name a Core durable kind, and `RecordEventRequest.kind` was the
# field typed as `RuntimeEventKind` — a signed field typed with a vocabulary Core refuses. Deleting the
# models is what makes the operation unrepresentable: there is no request shape, no response shape, no
# `Hypercall` member and no client method. A 0.3 frame naming `record_event` is an unknown operation.
#
# Historical record (do not resurrect):
#   * ABI/0.2's request shape was `RecordEventRequest(kind: RuntimeEventKind, core_event_id, detail)`;
#     its response was `RecordEventResult(admitted, refusal_reason)`.
#   * The one production call site was `loop.py:1759-1766`; it is removed in this round and the same
#     information stays Runtime-local through the Runtime log (§11 of the C2-R0 brief).


class RuntimeEventKind(str, Enum):
    """R1's event kinds. Closed. R2 adds action-lifecycle kinds by version, not by bag."""

    RUNTIME_STARTED = "RUNTIME_STARTED"
    MODEL_TURN = "MODEL_TURN"
    SCHEDULER_CHOICE = "SCHEDULER_CHOICE"
    ACTION_PROPOSED = "ACTION_PROPOSED"
    FINISH_PROPOSED = "FINISH_PROPOSED"
    RUNTIME_STOPPED = "RUNTIME_STOPPED"
    #: R3 — world observation material, offered as evidence.
    #:
    #: Added by version, not by bag (the rule this enum states), and added because R3.4 measured
    #: a real mismatch: observation material was reported as ``ACTION_PROPOSED``, and
    #: ``derive_frontier`` reads ``ACTION_PROPOSED`` as *"an action the Runtime proposed whose
    #: outcome is not yet known"* — so every recorded observation minted a phantom
    #: ``UNSETTLED_RUNTIME_WORK`` term and drove a spurious ``OBSERVE`` step.
    #:
    #: The writer meant "here is what the world showed"; the reader read "here is work I started
    #: and have not settled". One type, two incompatible semantics. They are now two types. See
    #: ``docs/r3/R3-OBSERVATION-PATH-AUDIT.md``.
    OBSERVATION_RECORDED = "OBSERVATION_RECORDED"
    #: **R9 C2-R2C** — the Runtime reported one executed effect to Core through
    #: `settle_effect` (ABI/0.4), and this entry records Core's typed answer (or refusal).
    #: Added by version, not by bag; Runtime-local, and nothing in `derive_frontier` reads it.
    #: It is deliberately NOT `OBSERVATION_RECORDED`, whose meaning (pair material reported
    #: Runtime-locally) R3.4 fixed and whose entry count controls read.
    SETTLEMENT_RECORDED = "SETTLEMENT_RECORDED"
    #: R3 — the Runtime read Core's proof state and re-derived the Frontier from it.
    #:
    #: Added by version, not by bag, and added because `Metrics = f(log)`
    #: (`10-OBSERVABILITY-AND-METRICS.md` §9) makes the log the *only* admissible source for a
    #: metric. R3's central new behaviour — the Runtime asking Core what is now unproven — left
    #: no trace at all: the read happened in a local variable. §41 asks for "verification
    #: feedback reads", and a read that is not in the log cannot be counted without a second
    #: store, which §9 forbids. This event is that trace, and it carries the Core-origin
    #: signature so a *change* in what Core says is also recomputable.
    PROOF_STATE_READ = "PROOF_STATE_READ"
    #: R3 — Core's answer to a finish proposal, whatever the verdict.
    #:
    #: Added by version, not by bag, for the same reason as `PROOF_STATE_READ`, and it repairs
    #: the same defect class §18 measured: the loop recorded Core's answer **under
    #: `FINISH_PROPOSED`**, the kind that names the Runtime's own proposal. One type carried two
    #: incompatible readings — `derive_frontier` even reads `FINISH_PROPOSED` as *"this work is
    #: settled"* — so "how many times did we propose" could not be separated from "how many times
    #: did Core answer". See `docs/r3/R3-PROOF-STATE-METRICS.md`.
    CORE_FINISH_DECISION = "CORE_FINISH_DECISION"
    #: R4 — the Runtime compiled a model-facing context frame.
    #:
    #: The signed taxonomy names this event `ContextCompiled(prefix_hash, epoch, reasons)`
    #: (`04-RUNTIME-STATE-AND-EVENTS.md` §3, Context row). It exists because up to R3.7 the
    #: model-facing projection left no trace at all: the bytes were built inline and never
    #: recorded, so "same inputs → byte-identical output" was unverifiable and an epoch move was
    #: unattributable. The detail is canonical (`context_detail`), so the R4 metrics are `f(log)`
    #: and every compaction outcome — including *skipped*, which Cline's C8 failure made
    #: invisible — is recomputable.
    CONTEXT_COMPILED = "CONTEXT_COMPILED"
    #: R4 — the Compiler declined to compact rather than drop protected material.
    #:
    #: `06-CONTEXT-COMPILER.md` §2.1 requires the refusal to be visible in its own right:
    #: *"and records a `COMPACTION_REFUSED` entry in the non-authoritative runtime log"*. A
    #: separate kind rather than a clause of `CONTEXT_COMPILED`, because a refusal is the one
    #: outcome an operator must be able to find without parsing every frame's detail.
    COMPACTION_REFUSED = "COMPACTION_REFUSED"
    #: R5 — a recovery began. Four kinds, not one per exception (§70): a *semantic* vocabulary that
    #: a metric and a reader can both use, and the smallest set that makes the questions in §69
    #: answerable from the log alone.
    #:
    #: `RECOVERY_STARTED` records that a process claimed the run and verified its history, with the
    #: log's watermark and the recovery decisions taken. Its existence is also what makes §20
    #: structural: a durable run with unsettled attempts cannot be continued by a process that never
    #: recorded a recovery.
    RECOVERY_STARTED = "RECOVERY_STARTED"
    #: R5 — one unsettled attempt was settled (by a probe, by policy, or by a human requirement).
    #: The detail carries the attempt id, the effect class, the policy and the action taken, so the
    #: effect-recovery table in the final report is `f(log)` rather than a narrative.
    RECOVERY_SETTLEMENT = "RECOVERY_SETTLEMENT"
    #: R5 — recovery reached its end and the run may continue. `RECOVERY_STARTED` without this one
    #: means a recovery that did not get that far, which is a state a reader must be able to see.
    #:
    #: **Named `FINISHED` and not `COMPLETED`, because this project's own guard forbids the latter
    #: word in a log kind** (`test_taxonomy_has_no_verdict_named_kind` bans `completed` among
    #: `verified / passed / succeeded / done`, per `04-…` §3). The rename is that control doing its
    #: job rather than a workaround for it: a reader scanning the taxonomy for a completion must not
    #: find a word that could be about the task. This one is about the recovery *procedure* — it says
    #: the reconstruction ran to its end, and says nothing about whether the task is done.
    RECOVERY_FINISHED = "RECOVERY_FINISHED"
    #: R5 — a derived checkpoint was discarded, with the reason (§34/§36). A separate kind because a
    #: discarded checkpoint is the one recovery event that must be visible even when everything else
    #: went well.
    CHECKPOINT_DISCARDED = "CHECKPOINT_DISCARDED"
    #: R6.5 — durable parent-child delegation lineage, in the parent's stream.
    #:
    #: Three kinds, not one per error (brief §66): `STARTED` records that the parent issued exactly one
    #: bounded child execution (with the delegation id, the child run id, the scope digest and the
    #: parent-charged budget), `RETURNED` that its material came back (with the content-deterministic
    #: result digest, brief §43), and `BLOCKED` that the child was refused before it started (a scope
    #: refusal, an exhausted budget, a second active child). The vocabulary is deliberately
    #: *what-happened*, not *what-it-means*: there is no `DELEGATION_COMPLETED` — the same rule that
    #: retired `RECOVERY_COMPLETED` in R5.1. The log records lineage; only a fresh Core projection
    #: may move proof state (brief §30/§66).
    DELEGATION_STARTED = "DELEGATION_STARTED"
    DELEGATION_RETURNED = "DELEGATION_RETURNED"
    DELEGATION_BLOCKED = "DELEGATION_BLOCKED"


# ======================================================================================
# 4. view — QUERY → projection | UNAVAILABLE
# ======================================================================================


class ViewName(str, Enum):
    """The projections R1 reads. A projection asked for by *name* is a parameter, not a verb.

    This is the merge that `12-ZR-ABI.md` §4.1 recorded: two QUERY hypercalls
    (`obligation_view`, `authority_view`) became one `view` because the projection is a
    parameter rather than an identity.
    """

    AUTHORITY = "AUTHORITY"
    OBLIGATIONS = "OBLIGATIONS"
    COUNTERS = "COUNTERS"
    #: R5 — **what the task means.** The projection the R4 interface proposal asked for, ruled
    #: `APPROVED_AS_R5_INTERFACE_REQUIREMENT` and implemented on the Runtime side here (§6/§78).
    #:
    #: It carries the task's *constraints* — spec ref and version, authority revision, the criteria
    #: and their evidence methods, allowed paths, `must_not_modify` — and deliberately carries no
    #: verdict, no `DONE`, no gate result, no admissibility and no proof state. Those belong to
    #: `AUTHORITY`, `OBLIGATIONS` and `COUNTERS`, and a projection that could carry a verdict would
    #: be a second decider.
    #:
    #: Its purpose is recovery: after a restart, Z1 must be re-acquired from canonical authority
    #: rather than from a persisted Runtime snapshot (§8/§29), and this is the name it re-acquires it
    #: through.
    TASK_AUTHORITY = "TASK_AUTHORITY"


class ViewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    what: ViewName


class ViewResult(BaseModel):
    """`UNAVAILABLE` is a first-class outcome, not an error.

    A projection that cannot be produced returns `available=False` with a reason; the Runtime
    then treats the corresponding frontier terms as *unknown* rather than as *absent*. Treating
    unavailable-as-absent is how a gate silently becomes a pass (Core I12 / `VACUOUS_PASS`).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    what: ViewName
    available: bool
    unavailable_reason: str = ""
    #: Opaque projection payload — parsed by the caller into a typed view. Kept as a dict only
    #: *inside* the transport where it is a decoded JSON document; no Runtime type accepts it
    #: directly without parsing into `CoreFactView` / `AuthorityProjection`.
    projection: dict[str, object] = Field(default_factory=dict)


# ======================================================================================
# 5. propose_finish — PROPOSAL → verdict (Core's, not ours)
# ======================================================================================


class ProposeFinishRequest(BaseModel):
    """The falsifiable core of the design.

    The Runtime proposes; Core decides. `criterion_evidence_refs` are **references** — the
    Runtime names evidence, it does not assert it. A refusal here is the expected outcome of
    B5 and is the behaviour that proves the boundary.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    criterion_evidence_refs: tuple[tuple[str, str], ...] = ()
    """(criterion_id, evidence_id) pairs. References only."""


class FinishVerdict(str, Enum):
    """Core's answer. Note: there is no `DONE` member.

    `DONE` is not a verdict the ABI carries — it is a state Core's `state.finish()` sets, and
    the Runtime learns of it by a projection read. A `DONE` member here would invite a Runtime
    to construct one, which is the exact failure this design exists to prevent.
    """

    ACCEPTED = "ACCEPTED"
    REFUSED = "REFUSED"
    MORE_EVIDENCE_REQUIRED = "MORE_EVIDENCE_REQUIRED"
    #: **R9 C2-R2C.** The real peer returns Core's own conclusion vocabulary verbatim
    #: (`VerificationConclusion`), so the words below arrive on the wire. They are added
    #: rather than mapped away because a client that renamed Core's conclusion would be
    #: editing Core's answer. `PASS` itself is projected onto `ACCEPTED` at the client
    #: (Core's PASS *is* the acceptance of a proposal; `DONE` still does not exist here),
    #: and both words below are terminal decisions the run carries.
    REPAIR_REQUIRED = "REPAIR_REQUIRED"
    PASS_WITH_WARNINGS = "PASS_WITH_WARNINGS"
    BLOCKED = "BLOCKED"


class FinishDecision(BaseModel):
    """A `DECISION`-class message. Core-origin by construction.

    Carries the `authority_epoch` and `evidence_snapshot_hash` it was decided under, so a
    verdict cannot be silently re-read under a different authority (`14-VERIFIED-COMPLETION-
    TRANSACTION.md`, VCT-NC).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    verdict: FinishVerdict
    #: Core's stated reason — a reason, not an exception (`AP22`, D1a).
    reason: str
    #: The transaction bindings.
    decided_under_authority_epoch: Annotated[int, Field(ge=0)]
    evidence_snapshot_hash: Opaque
    #: When refused, the deficit Core leaves behind. Non-empty for a *bounded* refusal (D1a:
    #: a bound requires a non-empty residual deficit as a precondition, not a side effect).
    residual_deficit: tuple[str, ...] = ()


# ======================================================================================
# 5. lease — REQUEST → lease decision
#    Declared; R1 is single-process and needs no lease (R5 owns it).
# ======================================================================================


class LeaseOp(str, Enum):
    ACQUIRE = "acquire"
    HEARTBEAT = "heartbeat"
    RELEASE = "release"


class LeaseRequest(BaseModel):
    """A lease operation. R1 declared it, R5 implements it (§37).

    `holder` is the asking writer's identity, and it is here rather than implicit because a lease
    whose holder is unknown cannot refuse the *second* writer — which is the only thing the lease
    exists to do. Core's own `veritas.lease` models the same three facts (holder, heartbeat, expiry)
    and the same refusal code (`STALE_LEASE`: *"your view of who holds this is out of date"*), and
    this shape mirrors them.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    op: LeaseOp
    ttl_seconds: Annotated[int, Field(gt=0)] | None = None
    #: Which writer is asking. Empty means "unnamed writer" — a caller that declines to identify
    #: itself gets the weakest answer, never a default identity that another process could inherit.
    holder: str = ""


class LeaseResult(BaseModel):
    """Core's answer about the lease. **Not a grant of anything but the writer role** (§38).

    Note the absences, which are the point: no permission, no criterion, no evidence, no verdict, no
    completion. Owning the run lease means *"this process is the current Runtime writer"* and
    nothing else; a structural control asserts no path reads it as anything more.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    op: LeaseOp
    granted: bool
    #: **R9 C2-R2C: `float`.** The real peer returns Core's wall-clock lease expiry, which
    #: is a float; the signed field was widened to carry the wire truth rather than have the
    #: client truncate Core's answer. No Runtime consumer reads it as a counter.
    expiry_epoch_seconds: float | None = None
    holder: str = ""
    reason: str = ""


# ======================================================================================
# R9 mechanisms A & B — **declared-only** wire shapes.
#
# These three pydantic models are the wire-shape counterpart of the Runtime-side
# observations `runtime/escrow.py` (DisagreementEscrow) and `runtime/provenance.py`
# (ProvenanceSeal). They are declared here so the shape Core will eventually be asked to
# accept is version-bounded, closed, and frozen — but they are **NOT WIRED IN** this round:
#
#   * They are not attached to any `Hypercall` enum member.
#   * They are not added as fields on `AuthorizeActionRequest` or `SettleEffectRequest`.
#   * They are not present in `IMPLEMENTED_HYPERCALLS` or `DEFERRED_HYPERCALLS`.
#
# The reason is `ABI-NC1`: the closed surface is currently pinned at six members
# (`assert len(Hypercall) == 6` in `tests/contract/test_abi_controls.py` and
# `test_r9_c2r0_semantic_admission.py`), `DEFERRED_HYPERCALLS` is pinned empty
# (`test_abi_controls.py` asserts `DEFERRED_HYPERCALLS == frozenset()`), and
# `core_schema.json` is a sha256 pin of what Core actually published
# (`PINNED_SIGNED_OPERATIONS` lists exactly the six). Adding a seventh operation or a new
# request field is a **Core-side version bump (ABI/0.5)**, not a Runtime patch. The Core
# proposals live at:
#
#   * `docs/CORE-INTERFACE-PROPOSAL-ESCROW.md`
#   * `docs/CORE-INTERFACE-PROPOSAL-PROVENANCE.md`
#
# Once Core publishes ABI/0.5 and `scripts/vendor_core_schema.py` re-pins, the wiring step
# (add the enum member, attach the optional field, bump the digest) is a separate, reviewed
# change. Until then these types are available for the Runtime-side producers to map onto,
# but no frame carrying them is sent.
# ======================================================================================


class ProvenanceSealWire(BaseModel):
    """Wire shape of `runtime.provenance.ProvenanceSeal` — R9 Mechanism B, declared-only.

    Strings, not enums, on purpose: Core owns the source-class vocabulary. The Runtime
    producer `ProvenanceSeal.to_dict()` already emits exactly this shape, so the mapping at
    the client boundary is 1:1 once the field is attached.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    observation_ids: tuple[Opaque, ...] = ()
    #: index-aligned source-channel words: USER_DIRECTED | SYSTEM_DERIVED |
    #: TOOL_RETURNED_TRUSTED | TOOL_RETURNED_UNTRUSTED
    source_classes: tuple[str, ...] = ()


class PublishDisagreementRequest(BaseModel):
    """Wire shape of `runtime.escrow.DisagreementEscrow` — R9 Mechanism A, declared-only.

    A one-way observation to Core governance, not an appeal and not a verdict. Once wired
    (ABI/0.5) this becomes the body of a `publish_disagreement` hypercall; until then the
    shape is frozen so the Core proposal can bind to it.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: Opaque
    core_verbatim: str
    disagreement_axis: Literal[
        "PASS_BUT_FRONTIER_NONEMPTY", "REJECT_BUT_FRESH_EVIDENCE", "OTHER"
    ]
    deficit: str
    evidence_ids_core: tuple[Opaque, ...] = ()
    evidence_ids_runtime: tuple[Opaque, ...] = ()
    frontier_snapshot_derived: dict[str, object] = Field(default_factory=dict)


class PublishDisagreementResult(BaseModel):
    """Governance's receipt for a published escrow — declared-only.

    Carries no verdict, no authority move; records that governance took note.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    recorded: bool
    governance_ref: Opaque | None = None
    decided_under_authority_epoch: Annotated[int, Field(ge=0)] = 0

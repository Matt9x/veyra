"""R9 mechanism A — **Disagreement Escrow (分歧托管)**.

What this module is, and what it is not
=======================================

The boundary is one-directional: when Core rejects, the Runtime obeys. But the other direction
has a gap. After Core emits a PASS-shaped finish decision, the Runtime's *derived* frontier —
recomputed wholesale from the authoritative log by `frontier.derive_frontier` — can still carry
non-empty deficits (Core-sourced obligations Core's own projection still reports, or evidence the
Runtime settled after the verdict that Core has not re-adjudicated). Today nothing on the Runtime
side turns that *structural mismatch* into a typed object Core governance can read.

`DisagreementEscrow` is that channel. It is a **sensor reading**, never an appeal and never a
mutation:

* it **never changes run state**. `evaluate_escrow` is a pure read over an already-derived
  `Frontier`, the received `CoreJudgmentObservation`, and the `ExecutionLog`. It calls no
  write method on `settlement`, `loop`, or the log. Its product is a frozen, serializable object.
* its **recipient is Core governance**, not the single verifier that issued the verdict. The
  escrow does not ask a verifier to re-judge; it hands the discrepancy to the layer that owns
  verifier reliability (doc 15 §5 names this as a *Core-owned* derived metric with no execution
  channel — this module supplies the observation feed for that channel, on the Runtime side).
* it does **no NLP / LLM content judgement**. It never reads the *meaning* of Core's verdict to
  score anything. Every comparison is structural: is the Core-sourced frontier non-empty? are
  there Runtime evidence ids that post-date the verdict? is repair still in flight? The verdict
  bucket itself is mapped off Core's own closed `FinishVerdict` enum on the wire, not inferred
  from prose.

Constitutional anchors (module docstring required by D11)
----------------------------------------------------------

* **C1 — Runtime never authorizes DONE.** No type here owns `VerificationConclusion`,
  `Phase.DONE`, or a `verified|passed|complete` field. The escrow *quotes* Core's words
  (`core_verbatim`) and consumes Core's closed wire bucket; it does not mint a verdict. The
  enum member `PASS_BUT_FRONTIER_NONEMPTY` names an *axis of observed disagreement* (a
  structural fact about two views), not a Runtime assertion that the task passed.
* **C4 — No second truth.** The frontier snapshot is **derived** by `frontier.derive_frontier`
  and passed in; this module neither recomputes authority, evidence admissibility, nor criterion
  satisfaction. It serializes a frontier another component already derived.
* **C7 — proposal / observation / evidence never collapsed.** The escrow lists evidence ids as
  *references* (`evidence_ids_core`, `evidence_ids_runtime`), never as Runtime-claimed proof;
  Runtime-side ids come from `OBSERVATION_RECORDED` log entries (observations), not from model
  prose.
* **D11 — every mechanism carries (a) a named negative control and (b) a named retirement
  condition.** The controls are **NC-E1 / NC-E2 / NC-E3** (`tests/contract/test_escrow_negative_controls.py`).
  The retirement condition and the falsifiable consequence **H6** are in
  `docs/r9/R9-DISAGREEMENT-ESCROW-DESIGN.md`.

Deliberate absences
-------------------

* No `appeal`, no `override`, no `repair` verb — the escrow cannot ask Core to re-run, and it
  cannot change the run's phase.
* No verifier-quality score. We do **not** adopt the VRR-Stop (arXiv 2026-08) shape, which models
  noisy-verifier quality *inside the repair loop*; that would make the Runtime judge its own
  adjudicator, which C1 forbids. We derive an observation; Core governance interprets it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable, Mapping

from ..abi import FinishVerdict, RuntimeEventKind
from .frontier import Frontier, FrontierTerm, TermSource
from .log import ChainedEntry, ExecutionLog


# ======================================================================================
# The received input: what Core most recently decided (a quote + a wire bucket)
# ======================================================================================


#: Coarse structural buckets mapped off Core's closed `FinishVerdict` enum. These are *received*
#: classifications of a Core-origin decision, not Runtime verdicts. The mapping is a pure enum
#: translation done once at the boundary (see `outcome_bucket_from_finish_verdict`); the escrow
#: never parses Core's prose to decide which bucket a verdict falls in.
class JudgmentBucket(str, Enum):
    """The shape of Core's most recent finish decision, read off the wire enum.

    `ACCEPTED` = Core accepted completion on the wire. `REFUSED` = Core did not accept
    (refused / repair required / more evidence required / blocked). `OTHER` = no usable
    finish decision has arrived yet. This bucket names the *structural* side of the comparison;
    it is not a Runtime assertion that anything passed.
    """

    ACCEPTED = "ACCEPTED"
    REFUSED = "REFUSED"
    OTHER = "OTHER"


def outcome_bucket_from_finish_verdict(verdict: FinishVerdict | None) -> JudgmentBucket:
    """Map Core's closed wire verdict onto the structural bucket the escrow compares on.

    Pure and structural: an enum translation, never prose. `PASS_WITH_WARNINGS` is accepted-shaped
    (Core did pass, with warnings); every non-accepted wire member is refused-shaped.
    """
    if verdict is None:
        return JudgmentBucket.OTHER
    if verdict in (FinishVerdict.ACCEPTED, FinishVerdict.PASS_WITH_WARNINGS):
        return JudgmentBucket.ACCEPTED
    if verdict in (
        FinishVerdict.REFUSED,
        FinishVerdict.REPAIR_REQUIRED,
        FinishVerdict.MORE_EVIDENCE_REQUIRED,
        FinishVerdict.BLOCKED,
    ):
        return JudgmentBucket.REFUSED
    return JudgmentBucket.OTHER


@dataclass(frozen=True)
class CoreJudgmentObservation:
    """A **received** record of Core's most recent finish decision. Read-only; not Runtime state.

    `verbatim` is Core's own words, quoted (the discipline of `log.CoreQuote`: we relay, never
    rewrite). `observed_at_seq` is the log seq at which Core's decision was recorded, so
    "evidence that post-dates the verdict" is a structural seq comparison rather than NLP.
    """

    run_id: str
    #: Core's most recent decision text, verbatim. Never rewritten by the Runtime.
    verbatim: str
    #: The wire bucket, mapped by `outcome_bucket_from_finish_verdict` (structural, not NLP).
    bucket: JudgmentBucket
    #: Evidence ids Core cited in this judgment.
    evidence_ids: tuple[str, ...] = ()
    #: Log seq at which this Core decision was recorded. -1 = "no decision observed yet".
    observed_at_seq: int = -1
    authority_epoch: int = 0

    def __post_init__(self) -> None:
        if not self.verbatim.strip():
            raise ValueError(
                "CoreJudgmentObservation.verbatim must be non-empty: a quoted Core decision "
                "may not be blank. Quote Core's own words; do not synthesize a verdict."
            )


# ======================================================================================
# The artifact: DisagreementEscrow
# =====================================================================================


class DisagreementAxis(str, Enum):
    """The structural axis of the observed disagreement. Closed; added by version only.

    These name *which two views disagree*, never who is right.
    """

    #: Core accepted completion on the wire, yet the Runtime's derived frontier still carries
    #: non-empty **Core-sourced** deficits (Core's own projection still reports open obligations).
    PASS_BUT_FRONTIER_NONEMPTY = "PASS_BUT_FRONTIER_NONEMPTY"
    #: Core refused completion on the wire, yet the Runtime holds settled observations (evidence
    #: ids) post-dating the refusal that Core did not cite, with no in-flight repair remaining.
    REJECT_BUT_FRESH_EVIDENCE = "REJECT_BUT_FRESH_EVIDENCE"
    #: Anything else that fails both trigger conditions but is still unexplained.
    OTHER = "OTHER"


#: The recipient. Escrow goes to Core *governance*, not to the verifier that issued the verdict.
RECIPIENT: str = "CORE_GOVERNANCE"


@dataclass(frozen=True)
class DisagreementEscrow:
    """A typed, serializable sensor reading that two authoritative views disagree.

    **This object changes nothing.** It is produced by a read-only judge and consumed by Core
    governance. It is not an appeal, not an override, not a repair instruction.
    """

    run_id: str
    #: Core's most recent judgment, verbatim. Never rewritten (C4: we relay, not recompute).
    core_verbatim: str
    #: The Runtime-derived frontier snapshot, produced by `frontier.derive_frontier` and passed
    #: in. It is *derived*, not self-authored (C4).
    frontier_snapshot_derived: Mapping[str, object]
    #: Evidence ids Core cited in its judgment.
    evidence_ids_core: tuple[str, ...]
    #: Evidence ids the Runtime holds (from `OBSERVATION_RECORDED` log entries), as references.
    evidence_ids_runtime: tuple[str, ...]
    disagreement_axis: DisagreementAxis
    #: A non-empty, machine-readable description of the deficit. Empty is refused at construction.
    deficit: str
    #: The authority epoch under which this observation was made.
    authority_epoch: int = 0

    def __post_init__(self) -> None:
        if not self.deficit.strip():
            # NC-E2: a blank deficit is refused. A bound that leaves the deficit empty is not a
            # sensor reading — it is an attempt to pass silently, which D1a already forbids.
            raise ValueError(
                "DisagreementEscrow.deficit must be a non-empty string describing the observed "
                "disagreement; an empty deficit would be a silent pass."
            )
        if not self.core_verbatim.strip():
            raise ValueError(
                "DisagreementEscrow.core_verbatim must quote Core's words; a blank quote "
                "would be the Runtime inventing a Core verdict (C1)."
            )

    @property
    def recipient(self) -> str:
        """The recipient is Core governance, never the single verifier on the wire."""
        return RECIPIENT

    def to_dict(self) -> dict[str, object]:
        """Serializable form. Deterministic; suitable for a FACT-class record or Core governance.

        Contains no run-state mutation, no verdict, and no authority claim — only the snapshot and
        the references the two sides hold.
        """
        return {
            "kind": "DisagreementEscrow",
            "recipient": self.recipient,
            "run_id": self.run_id,
            "core_verbatim": self.core_verbatim,
            "frontier_snapshot_derived": dict(self.frontier_snapshot_derived),
            "evidence_ids_core": list(self.evidence_ids_core),
            "evidence_ids_runtime": list(self.evidence_ids_runtime),
            "disagreement_axis": self.disagreement_axis.value,
            "deficit": self.deficit,
            "authority_epoch": self.authority_epoch,
        }


# ======================================================================================
# The read-only judge
# ======================================================================================


def _runtime_evidence_after(log: ExecutionLog, *, after_seq: int) -> set[str]:
    """Evidence ids the Runtime recorded as observations **after** a given log seq.

    Structural: reads `OBSERVATION_RECORDED` entries' `core_event_id` references. Not NLP.
    """
    out: set[str] = set()
    if after_seq < 0:
        return out
    for chained in log:
        e = chained.entry
        if e.kind is RuntimeEventKind.OBSERVATION_RECORDED and e.seq > after_seq and e.core_event_id:
            out.add(e.core_event_id)
    return out


def _core_sourced_terms(frontier: Frontier) -> tuple[FrontierTerm, ...]:
    """Frontier terms Core itself sourced (relayed, not Runtime-invented)."""
    return tuple(t for t in frontier.terms if t.source is TermSource.CORE)


def _runtime_sourced_terms(frontier: Frontier) -> tuple[FrontierTerm, ...]:
    """Frontier terms that are the Runtime's own unsettled work (explainable by definition)."""
    return tuple(t for t in frontier.terms if t.source is TermSource.RUNTIME)


def _snapshot(frontier: Frontier) -> dict[str, object]:
    """Serialize an already-derived frontier. We do not re-derive; we relay (C4)."""
    return {
        "run_id": frontier.run_id,
        "derived_under_authority_epoch": frontier.derived_under_authority_epoch,
        "is_complete_view": frontier.is_complete_view,
        "unavailable_projections": list(frontier.unavailable_projections),
        "terms": [
            {
                "kind": t.kind.value,
                "source": t.source.value,
                "key": t.key,
                "state": t.state.value,
                "detail": t.detail,
            }
            for t in frontier.terms
        ],
    }


def evaluate_escrow(
    frontier: Frontier,
    judgment: CoreJudgmentObservation,
    log: ExecutionLog,
) -> list[DisagreementEscrow]:
    """Read-only judge: produce zero or one `DisagreementEscrow` candidate.

    **Pure and side-effect-free.** It reads `frontier` (already derived by `derive_frontier`),
    the received `judgment`, and the append-only `log`. It never appends to the log, never calls a
    `settlement`/`loop` write method, and never mutates the frontier. (NC-E1 pins this.)

    A candidate is produced **only when both** conditions hold:

    1. Core's recent judgment and the Runtime-derived frontier disagree *structurally*; and
    2. the Runtime **cannot explain** the disagreement from its own log. If it can explain it
       (NC-E3) — the outstanding frontier is its own in-flight work, or the fresh evidence it is
       still actively repairing — it goes back to gather evidence and produces **no** escrow.

    The Runtime does not read Core's prose to decide this; it compares structural sets.
    """
    core_terms = _core_sourced_terms(frontier)
    rt_terms = _runtime_sourced_terms(frontier)
    snapshot = _snapshot(frontier)
    runtime_evidence_after = _runtime_evidence_after(
        log, after_seq=judgment.observed_at_seq
    )
    core_evidence = set(judgment.evidence_ids)

    # ---- Axis 1: Core accepted, but Core-sourced frontier terms are still open -------------
    if judgment.bucket is JudgmentBucket.ACCEPTED and core_terms:
        # NC-E3 explainability: if the ONLY non-empty frontier terms are Runtime-local unsettled
        # work, the Runtime can explain them ("my own in-flight actions, awaiting adjudication")
        # — that is not a disagreement with Core, it is a queue. No escrow.
        # Here core_terms is non-empty, so the Runtime *cannot* explain the gap: Core accepted on
        # the wire while its own projection still reports open deficits. Escrow to governance.
        keys = ", ".join(f"{t.kind.value}:{t.key}" for t in core_terms)
        deficit = (
            f"Core decision bucket=ACCEPTED yet the Runtime-derived frontier still carries "
            f"{len(core_terms)} Core-sourced open term(s): {keys}. The Runtime cannot explain "
            f"this from its own log; it relays the discrepancy, it does not adjudicate it."
        )
        return [
            DisagreementEscrow(
                run_id=judgment.run_id,
                core_verbatim=judgment.verbatim,
                frontier_snapshot_derived=snapshot,
                evidence_ids_core=tuple(sorted(core_evidence)),
                evidence_ids_runtime=tuple(sorted(runtime_evidence_after)),
                disagreement_axis=DisagreementAxis.PASS_BUT_FRONTIER_NONEMPTY,
                deficit=deficit,
                authority_epoch=judgment.authority_epoch,
            )
        ]

    # ---- Axis 2: Core refused, but Runtime holds fresh, settled evidence with no repair in --
    if judgment.bucket is JudgmentBucket.REFUSED:
        fresh = runtime_evidence_after - core_evidence
        if fresh:
            # NC-E3 explainability: if the Runtime still has unsettled Runtime-local work, it is
            # mid-repair and can explain the fresh evidence as "already being gathered / submitted".
            # The correct act is to keep repairing, not to escrow.
            if rt_terms:
                return []
            deficit = (
                f"Core decision bucket=REFUSED yet the Runtime holds {len(fresh)} settled "
                f"observation id(s) post-dating the refusal that Core did not cite "
                f"({', '.join(sorted(fresh))}) and no in-flight Runtime repair remains. The "
                f"Runtime cannot reconcile this from its own log."
            )
            return [
                DisagreementEscrow(
                    run_id=judgment.run_id,
                    core_verbatim=judgment.verbatim,
                    frontier_snapshot_derived=snapshot,
                    evidence_ids_core=tuple(sorted(core_evidence)),
                    evidence_ids_runtime=tuple(sorted(fresh)),
                    disagreement_axis=DisagreementAxis.REJECT_BUT_FRESH_EVIDENCE,
                    deficit=deficit,
                    authority_epoch=judgment.authority_epoch,
                )
            ]

    # No structural disagreement, or it is explainable. The Runtime goes back to work.
    return []


__all__ = [
    "DisagreementAxis",
    "DisagreementEscrow",
    "CoreJudgmentObservation",
    "JudgmentBucket",
    "RECIPIENT",
    "evaluate_escrow",
    "outcome_bucket_from_finish_verdict",
]

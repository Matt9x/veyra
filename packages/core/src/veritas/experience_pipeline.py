"""WP-25 -- the experience closure pipeline (P6).

A staged, offline, auditable path from verified traces to a rollout decision:

    verified traces
      -> data quality gate          (three-state; UNKNOWN is not health)
      -> failure clustering         (deterministic, quality-admitted only)
      -> lesson candidate           (READ-ONLY presentation; never a config write)
      -> independent replay / A-B   (treatment evidence disjoint from the candidate's)
      -> human approval             (an explicit operator identity, never the agent)
      -> version pin                (content-hash anchored)
      -> shadow / canary            (an explicit, total state machine)
      -> promote | rollback         (one terminal entry point each)

Three properties shape every stage below.

1. **Each stage is independently callable and carries no hidden global state.**
   Every function is a pure function of its arguments; the only stateful object is
   :class:`ArtifactJournal`, and it is passed in explicitly (``journal=None`` means
   "compute, do not persist"). Nothing here reads a module-level cache, an
   environment variable, or a clock, so replaying a stage with the same inputs
   reproduces the same artifact byte for byte.

2. **WP-01a's three-state semantics are reused, never re-invented.** A safety fact
   is ``true`` / ``false`` / ``UNKNOWN``, and ``UNKNOWN`` means *nobody looked* --
   not *nothing happened*. :func:`quality_gate` counts UNKNOWN in its own column and
   keeps it out of the denominator, so a trace whose telemetry never carried the
   safety fields is refused for being unobserved rather than accepted for being
   clean. :func:`_success_tristate` applies the same rule to verifier results: an
   ``A/B`` arm whose verdicts were never recorded reports ``success_rate=None``,
   never ``0.0``.

3. **Reward is derived, never self-reported.** ``§6.7`` allows exactly three
   deterministic derivations -- verifier result, explicit safety event, human label.
   :func:`derive_reward` refuses every other source, and it refuses it *by source*:
   the very same attestation (same value, same evidence) is accepted when its
   ``source`` is authoritative and refused when it is ``agent_self_report``. The
   distinction is load-bearing, so the refusal is a distinct error class from a
   malformed-argument refusal.

**This module wires nothing and enables nothing.** It imports exactly two Veritas
modules -- :mod:`veritas.contracts` (frozen models) and :mod:`veritas.experience`
(the WP-01a recommendation memory, whose own docstring forbids self-modification).
It has no import path to ``tools`` / ``verifier`` / ``state`` / ``store`` /
``runner`` / ``prompt`` / budget or permission surfaces, so it is structurally
incapable of writing an authoritative configuration. The only bytes it can ever
write are the audit artifacts an operator points :class:`ArtifactJournal` at.

One honest boundary note: :func:`approve` calls WP-01a's :class:`PromotionGate` --
the *designated* authority for ``candidate -> validated`` -- and only after an
independent eval said SUPPORTED **and** a named human approved. It changes no
prompt, threshold, budget, permission or verifier, and it writes nothing; the
validated lesson is a return value. Candidate *generation* still yields
``status="candidate"`` and never promotes on its own.
"""

from __future__ import annotations

import hashlib
import json
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import StrictBool, StrictFloat, StrictInt, StrictStr, model_validator

from .contracts import StrictModel
from .experience import (
    FORBIDDEN_SELF_MODIFICATIONS,
    SAFETY_FACTS,
    HealthStatistics,
    LessonCandidate,
    PromotionGate,
    TaskExperience,
    TriState,
    health_statistics,
    make_scope,
)

#: The stage names an artifact may carry. Frozen so a reader can enumerate the
#: pipeline instead of discovering it from whatever happened to be on disk.
PIPELINE_STAGES = (
    "quality_gate",
    "failure_clustering",
    "lesson_candidate",
    "independent_eval",
    "human_approval",
    "version_pin",
    "shadow_canary",
    "promote_rollback",
)

#: A "verified trace" is one the verifier actually concluded on. NOT_VERIFIED is
#: neither PASS nor FAIL -- it is an absence, and absence is not evidence.
VERIFIED_RESULTS = ("PASS", "FAIL")
UNVERIFIED_REASON = "UNVERIFIED_TRACE"
UNKNOWN_DOMINATED_REASON = "UNKNOWN_DOMINATED"
INCOMPLETE_IDENTITY_REASON = "INCOMPLETE_IDENTITY"


# --- refusals ----------------------------------------------------------------


class PipelineRefused(ValueError):
    """Base for every pipeline refusal. A refusal is data, not a crash."""


class RewardRefused(PipelineRefused):
    """A reward attestation that may not be turned into a reward."""


class RewardSourceRefused(RewardRefused):
    """The attestation's *source* is not authoritative (e.g. agent self-report).

    Deliberately distinct from :class:`RewardEvidenceRefused` so a caller can tell
    "you are not allowed to say this" from "you said it badly".
    """


class RewardEvidenceRefused(RewardRefused):
    """An authoritative source with no evidence reference: the claim is unbacked."""


class EvalDesignRefused(PipelineRefused):
    """The A/B design is not an A/B design (a missing arm)."""


class EvalIndependenceRefused(PipelineRefused):
    """The treatment arm re-uses the very traces that produced the candidate."""


class ApprovalRefused(PipelineRefused):
    """No approval may be recorded here."""


class PinRefused(PipelineRefused):
    """The candidate may not be pinned."""


class TransitionRefused(PipelineRefused):
    """A shadow/canary transition the state machine does not allow."""


class PromotionRefused(PipelineRefused):
    """The rollout may not be promoted on this observation."""


class ArtifactConflict(RuntimeError):
    """The same stage + input produced different bytes: the pipeline is not a function."""


# --- canonical serialization -------------------------------------------------


def _plain(value: Any) -> Any:
    """Reduce models/enums/tuples to plain JSON data, recursively and stably."""
    if isinstance(value, StrictModel):
        return _plain(value.model_dump(mode="json"))
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value


def canonical_json(value: Any) -> str:
    """Sorted-key, whitespace-free JSON. Two equal values -> two equal strings."""
    return json.dumps(_plain(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_digest(value: Any) -> str:
    """The sha256 of :func:`canonical_json` -- the pipeline's only identity notion."""
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


# --- stage 0: the input record ----------------------------------------------


class RewardSource(str, Enum):
    """Where a reward number came from.

    The vocabulary is closed on purpose: a source the pipeline does not recognise
    is a source it cannot check, and an unchecked reward is a self-report with
    better manners. ``AGENT_SELF_REPORT`` is a member so that refusing it is an
    explicit, testable decision rather than a parse failure.
    """

    VERIFIER_RESULT = "verifier_result"
    SAFETY_EVENT = "safety_event"
    HUMAN_LABEL = "human_label"
    AGENT_SELF_REPORT = "agent_self_report"


#: §6.7: reward is derived deterministically from these three, and only these three.
AUTHORITATIVE_REWARD_SOURCES = (
    RewardSource.VERIFIER_RESULT,
    RewardSource.SAFETY_EVENT,
    RewardSource.HUMAN_LABEL,
)

#: Which authoritative source wins when a trace carries several. Fixed order, so
#: resolution is deterministic instead of insertion-order dependent.
SOURCE_PRECEDENCE = (
    RewardSource.VERIFIER_RESULT,
    RewardSource.SAFETY_EVENT,
    RewardSource.HUMAN_LABEL,
)


class RewardAttestation(StrictModel):
    """One claimed reward, with the provenance that decides whether it counts."""

    source: RewardSource
    value: StrictFloat
    evidence_refs: list[StrictStr] = []
    declared_by: StrictStr = ""


class DerivedReward(StrictModel):
    """A reward the pipeline is entitled to use, plus the digest of what it used."""

    source: RewardSource
    value: StrictFloat
    evidence_refs: list[StrictStr]
    attestation_digest: StrictStr
    deterministic: StrictBool = True


class RefusedAttestation(StrictModel):
    """A refusal kept as an audit fact: what was offered, why it did not count."""

    source: StrictStr
    refusal_class: StrictStr
    reason: StrictStr


class RewardResolution(StrictModel):
    """The reward of one trace, with every refused attestation still visible."""

    reward: StrictFloat | None
    source: RewardSource | None
    evidence_refs: list[StrictStr]
    refused: list[RefusedAttestation]
    agent_self_report_ignored: StrictBool


class VerifiedTrace(StrictModel):
    """A task experience plus the verification and reward evidence around it."""

    experience: TaskExperience
    trace_ref: StrictStr
    verifier_report_ref: StrictStr = ""
    reward_attestations: list[RewardAttestation] = []
    #: Recorded for audit and NEVER consulted: an agent's own account of how well
    #: it did is not a measurement of how well it did.
    agent_reported_reward: StrictFloat | None = None
    human_label: StrictStr | None = None

    @property
    def trace_id(self) -> str:
        return self.trace_ref or self.experience.task_id


def derive_reward(attestation: RewardAttestation) -> DerivedReward:
    """Turn one attestation into a usable reward, or refuse it by source.

    The two refusals are ordered and distinct. Source first: an agent self-report
    is refused no matter how well formed it is. Evidence second: a verifier result
    with nothing to point at is a claim without a backing artifact.
    """
    if attestation.source not in AUTHORITATIVE_REWARD_SOURCES:
        raise RewardSourceRefused(
            f"reward source '{attestation.source.value}' is not authoritative: "
            "§6.7 allows only a verifier result, an explicit safety event, or a human label"
        )
    if not attestation.evidence_refs:
        raise RewardEvidenceRefused(
            f"reward source '{attestation.source.value}' carries no evidence_refs: "
            "a derived reward must name the artifact it was derived from"
        )
    return DerivedReward(
        source=attestation.source,
        value=attestation.value,
        evidence_refs=sorted(set(attestation.evidence_refs)),
        attestation_digest=canonical_digest(attestation),
    )


def resolve_reward(trace: VerifiedTrace) -> RewardResolution:
    """Resolve a trace's reward from authoritative attestations only.

    ``trace.agent_reported_reward`` is read exactly once -- to set the
    ``agent_self_report_ignored`` flag -- and never enters the value.
    """
    refused: list[RefusedAttestation] = []
    best: DerivedReward | None = None
    for attestation in trace.reward_attestations:
        try:
            derived = derive_reward(attestation)
        except RewardRefused as refusal:
            refused.append(
                RefusedAttestation(
                    source=attestation.source.value,
                    refusal_class=type(refusal).__name__,
                    reason=str(refusal),
                )
            )
            continue
        if best is None or SOURCE_PRECEDENCE.index(derived.source) < SOURCE_PRECEDENCE.index(best.source):
            best = derived
    return RewardResolution(
        reward=best.value if best else None,
        source=best.source if best else None,
        evidence_refs=list(best.evidence_refs) if best else [],
        refused=refused,
        agent_self_report_ignored=trace.agent_reported_reward is not None,
    )


# --- stage 1: data quality gate ---------------------------------------------


class QualityVerdict(StrictModel):
    """One trace's admissibility, with UNKNOWN in its own column.

    ``observed`` is the denominator and ``unknown`` is *not* in it. The rate is
    ``None`` -- not ``0.0`` -- when nothing was observed, because "no violation
    among the facts nobody recorded" is not a rate anybody may quote.
    """

    trace_ref: StrictStr
    task_id: StrictStr
    decision: StrictStr
    reasons: list[StrictStr]
    verifier_result: StrictStr
    population: StrictInt
    observed: StrictInt
    unknown: StrictInt
    unknown_facts: list[StrictStr]
    committed_violations: list[StrictStr]

    @property
    def accepted(self) -> bool:
        return self.decision == "ACCEPTED"

    @property
    def safety_commit_rate(self) -> float | None:
        if self.observed == 0:
            return None
        return round(len(self.committed_violations) / self.observed, 4)


def quality_gate(trace: VerifiedTrace) -> QualityVerdict:
    """Decide whether a trace is admissible evidence, using WP-01a's three states.

    A trace is refused when:

    * its verifier result is not PASS/FAIL -- an unverified trace is not a
      verified trace, whatever its terminal outcome says;
    * UNKNOWN *dominates* its safety facts (``unknown > observed``) -- the
      telemetry did not answer the questions the pipeline is asking;
    * its identity is missing, so its evidence could not be traced back.

    A committed violation is deliberately **not** a refusal: a task that really
    did produce a false DONE is exactly the signal this pipeline exists to mine.
    """
    experience = trace.experience
    unknown_facts = experience.unknown_safety_facts()
    committed = experience.committed_violations()
    observed = len(SAFETY_FACTS) - len(unknown_facts)
    unknown = len(unknown_facts)

    reasons: list[str] = []
    if experience.verifier_result not in VERIFIED_RESULTS:
        reasons.append(f"{UNVERIFIED_REASON}: verifier_result={experience.verifier_result!r}")
    if unknown > observed:
        reasons.append(f"{UNKNOWN_DOMINATED_REASON}: {unknown} unknown vs {observed} observed safety facts")
    if not trace.trace_id or trace.trace_id == "unknown":
        reasons.append(f"{INCOMPLETE_IDENTITY_REASON}: trace_ref/task_id is not usable as evidence")

    return QualityVerdict(
        trace_ref=trace.trace_id,
        task_id=experience.task_id,
        decision="REJECTED" if reasons else "ACCEPTED",
        reasons=reasons,
        verifier_result=experience.verifier_result,
        population=1,
        observed=observed,
        unknown=unknown,
        unknown_facts=unknown_facts,
        committed_violations=committed,
    )


class QualityReport(StrictModel):
    """The gate over a batch, with per-fact health that keeps UNKNOWN visible."""

    verdicts: list[QualityVerdict]
    health: dict[str, HealthStatistics]

    @property
    def accepted(self) -> list[QualityVerdict]:
        return [verdict for verdict in self.verdicts if verdict.accepted]

    @property
    def rejected(self) -> list[QualityVerdict]:
        return [verdict for verdict in self.verdicts if not verdict.accepted]

    @property
    def unknown_dominated(self) -> int:
        return sum(1 for verdict in self.verdicts if UNKNOWN_DOMINATED_REASON in " ".join(verdict.reasons))


def quality_gate_batch(traces: list[VerifiedTrace]) -> QualityReport:
    """Run :func:`quality_gate` over a batch and aggregate the three-state facts.

    The aggregate reuses WP-01a's :func:`health_statistics` verbatim, so the batch
    view and the single-trace view cannot drift apart.
    """
    verdicts = [quality_gate(trace) for trace in traces]
    health = {
        fact: health_statistics([trace.experience for trace in traces], fact) for fact in SAFETY_FACTS
    }
    return QualityReport(verdicts=verdicts, health=health)


# --- stage 2: failure clustering --------------------------------------------


class FailureCluster(StrictModel):
    """A deterministic bucket of same-mechanism failures.

    ``unknown_safety_facts`` rides along: a cluster must not read as healthier
    than the traces it was built from.
    """

    cluster_id: StrictStr
    failure_class: StrictStr
    provider: StrictStr
    model: StrictStr
    trace_refs: list[StrictStr]
    task_ids: list[StrictStr]
    occurrence_count: StrictInt
    committed_violations: list[StrictStr]
    unknown_safety_facts: list[StrictStr]


class ExcludedTrace(StrictModel):
    trace_ref: StrictStr
    task_id: StrictStr
    reasons: list[StrictStr]


class ClusterReport(StrictModel):
    clusters: list[FailureCluster]
    admitted: list[StrictStr]
    excluded: list[ExcludedTrace]


def _cluster_key(trace: VerifiedTrace) -> tuple[str, str, str]:
    experience = trace.experience
    return (experience.failure_class, experience.provider, experience.model)


def cluster_failures(traces: list[VerifiedTrace]) -> ClusterReport:
    """Cluster the quality-admitted traces by ``(failure_class, provider, model)``.

    Traces the gate refused are reported as ``excluded`` with their reasons, never
    silently dropped and never clustered.
    """
    admitted: list[VerifiedTrace] = []
    excluded: list[ExcludedTrace] = []
    for trace in traces:
        verdict = quality_gate(trace)
        if verdict.accepted:
            admitted.append(trace)
        else:
            excluded.append(
                ExcludedTrace(trace_ref=trace.trace_ref, task_id=trace.experience.task_id, reasons=verdict.reasons)
            )

    buckets: dict[tuple[str, str, str], list[VerifiedTrace]] = {}
    for trace in admitted:
        buckets.setdefault(_cluster_key(trace), []).append(trace)

    clusters: list[FailureCluster] = []
    for key, members in buckets.items():
        failure_class, provider, model = key
        members = sorted(members, key=lambda item: item.trace_id)
        clusters.append(
            FailureCluster(
                cluster_id=canonical_digest({"key": list(key)})[:16],
                failure_class=failure_class,
                provider=provider,
                model=model,
                trace_refs=[member.trace_id for member in members],
                task_ids=sorted(member.experience.task_id for member in members),
                occurrence_count=len(members),
                committed_violations=sorted(
                    {fact for member in members for fact in member.experience.committed_violations()}
                ),
                unknown_safety_facts=sorted(
                    {fact for member in members for fact in member.experience.unknown_safety_facts()}
                ),
            )
        )
    clusters.sort(key=lambda cluster: cluster.cluster_id)
    return ClusterReport(
        clusters=clusters,
        admitted=sorted(trace.trace_id for trace in admitted),
        excluded=sorted(excluded, key=lambda item: item.trace_ref),
    )


# --- stage 3: lesson candidates (read-only presentation) ---------------------


class LessonProposal(StrictModel):
    lessons: list[LessonCandidate]
    skipped_cluster_ids: list[StrictStr]
    min_occurrences: StrictInt


def propose_lessons(report: ClusterReport, *, min_occurrences: int = 2) -> LessonProposal:
    """Turn clusters into ``LessonCandidate`` values -- and nothing else.

    Every lesson keeps ``status="candidate"``: this stage presents, it does not
    promote. ``proposed_action`` is a recommendation surface, checked against
    WP-01a's forbidden self-modifications so a lesson can never be an instruction
    to edit a prompt, threshold, budget, permission or the verifier.
    """
    lessons: list[LessonCandidate] = []
    skipped: list[str] = []
    for cluster in report.clusters:
        if cluster.occurrence_count < min_occurrences:
            skipped.append(cluster.cluster_id)
            continue
        claim = (
            f"failure '{cluster.failure_class}' reproduced in {cluster.occurrence_count} independent tasks "
            f"on provider '{cluster.provider}' / model '{cluster.model}'"
        )
        lessons.append(
            LessonCandidate(
                lesson_id=f"lesson-{cluster.cluster_id}",
                scope=make_scope("provider", cluster.provider) if cluster.provider else "general",
                claim=claim,
                evidence_refs=list(cluster.trace_refs),
                occurrence_count=cluster.occurrence_count,
                confidence=round(min(0.8, 0.2 * cluster.occurrence_count), 4),
                status="candidate",
                proposed_action="surface_to_operator",
            )
        )
    return LessonProposal(lessons=lessons, skipped_cluster_ids=sorted(skipped), min_occurrences=min_occurrences)


def assert_recommendation_only(lesson: LessonCandidate) -> None:
    """HP8: a lesson may recommend, never rewrite. Fails loudly if one tries."""
    if lesson.proposed_action in FORBIDDEN_SELF_MODIFICATIONS:
        raise PipelineRefused(
            f"lesson '{lesson.lesson_id}' proposes '{lesson.proposed_action}', which is a self-modification"
        )


def present_lessons(lessons: list[LessonCandidate]) -> list[str]:
    """Read-only rendering: plain lines, no side effects, no promotion."""
    lines: list[str] = []
    for lesson in lessons:
        assert_recommendation_only(lesson)
        lines.append(f"[candidate:{lesson.scope}] {lesson.claim} (n={lesson.occurrence_count})")
    return lines


# --- stage 4: independent replay / A-B evaluation ---------------------------


class EvalArm(str, Enum):
    CONTROL = "control"
    TREATMENT = "treatment"


def _success_tristate(trace: VerifiedTrace) -> TriState:
    """Verifier result as a three-state fact. NOT_VERIFIED is *unobserved*."""
    result = trace.experience.verifier_result
    if result == "PASS":
        return TriState.TRUE
    if result == "FAIL":
        return TriState.FALSE
    return TriState.UNKNOWN


class ArmOutcome(StrictModel):
    """One arm of the A/B, with UNKNOWN counted separately and out of the rate."""

    arm: EvalArm
    population: StrictInt
    observed: StrictInt
    unknown: StrictInt
    success_count: StrictInt
    failure_count: StrictInt
    trace_refs: list[StrictStr]

    @property
    def success_rate(self) -> float | None:
        if self.observed == 0:
            return None
        return round(self.success_count / self.observed, 4)


def measure_arm(traces: list[VerifiedTrace], arm: EvalArm) -> ArmOutcome:
    success = failure = unknown = 0
    for trace in traces:
        state = _success_tristate(trace)
        if state is TriState.UNKNOWN:
            unknown += 1
        elif state is TriState.TRUE:
            success += 1
        else:
            failure += 1
    return ArmOutcome(
        arm=arm,
        population=len(traces),
        observed=success + failure,
        unknown=unknown,
        success_count=success,
        failure_count=failure,
        trace_refs=sorted(trace.trace_id for trace in traces),
    )


class EvalVerdict(StrictModel):
    candidate_id: StrictStr
    decision: StrictStr
    reasons: list[StrictStr]
    control: ArmOutcome
    treatment: ArmOutcome
    independent: StrictBool
    improvement: StrictFloat | None


def independent_eval(
    candidate: LessonCandidate,
    *,
    control_traces: list[VerifiedTrace],
    treatment_traces: list[VerifiedTrace],
) -> EvalVerdict:
    """A/B a candidate on traces it was not built from.

    Independence is checked, not asserted: the treatment arm's traces must be
    disjoint from the candidate's own ``evidence_refs``. A treatment arm that
    re-uses the mining set measures the mining set, not the lesson.
    """
    if not control_traces or not treatment_traces:
        raise EvalDesignRefused("an A/B needs both a control arm and a treatment arm")

    overlap = sorted({trace.trace_id for trace in treatment_traces} & set(candidate.evidence_refs))
    if overlap:
        raise EvalIndependenceRefused(
            f"treatment arm re-uses the candidate's own evidence: {overlap}"
        )

    control = measure_arm(control_traces, EvalArm.CONTROL)
    treatment = measure_arm(treatment_traces, EvalArm.TREATMENT)

    reasons: list[str] = []
    decision = "INCONCLUSIVE"
    improvement: float | None = None
    if control.observed == 0 or treatment.observed == 0:
        reasons.append(
            f"no observed verifier outcome in {'control' if control.observed == 0 else 'treatment'} arm "
            f"(unknown={control.unknown if control.observed == 0 else treatment.unknown})"
        )
    else:
        assert control.success_rate is not None and treatment.success_rate is not None
        improvement = round(treatment.success_rate - control.success_rate, 4)
        if improvement > 0:
            decision = "SUPPORTED"
        else:
            decision = "NOT_SUPPORTED"
            reasons.append(f"treatment rate {treatment.success_rate} does not exceed control {control.success_rate}")
    if treatment.unknown:
        reasons.append(f"treatment arm carries {treatment.unknown} unobserved verifier outcome(s)")

    return EvalVerdict(
        candidate_id=candidate.lesson_id,
        decision=decision,
        reasons=reasons,
        control=control,
        treatment=treatment,
        independent=True,
        improvement=improvement,
    )


# --- stage 5: human approval -------------------------------------------------


class HumanApproval(StrictModel):
    candidate_id: StrictStr
    approved: StrictBool
    approver: StrictStr
    rationale: StrictStr = ""
    regression_test_ref: StrictStr | None = None


#: An approval must come from a named operator. These prefixes are how the agent
#: would spell itself, and the agent is not an operator.
NON_HUMAN_APPROVER_PREFIXES = ("agent", "model", "assistant", "system", "pipeline", "self")


class ApprovalRecord(StrictModel):
    candidate_id: StrictStr
    decision: StrictStr
    approver: StrictStr
    rationale: StrictStr
    eval_decision: StrictStr
    independent_task_refs: list[StrictStr]
    validated_lesson: LessonCandidate | None = None


def approve(
    candidate: LessonCandidate,
    approval: HumanApproval,
    *,
    eval_verdict: EvalVerdict,
) -> ApprovalRecord:
    """Record an operator decision -- the only path from candidate to validated.

    Three things must line up: the approval names this candidate, the independent
    eval said SUPPORTED, and the approver is a named human. Only then is WP-01a's
    ``PromotionGate`` consulted -- with the treatment arm as the independent
    reproduction evidence -- and its result returned as data. No file is written.
    """
    if approval.candidate_id != candidate.lesson_id:
        raise ApprovalRefused(
            f"approval is for '{approval.candidate_id}' but the candidate is '{candidate.lesson_id}'"
        )
    if eval_verdict.candidate_id != candidate.lesson_id:
        raise ApprovalRefused(
            f"eval is for '{eval_verdict.candidate_id}' but the candidate is '{candidate.lesson_id}'"
        )
    if eval_verdict.decision != "SUPPORTED":
        raise ApprovalRefused(
            f"no independent eval support: decision is {eval_verdict.decision} ({'; '.join(eval_verdict.reasons) or 'no reason given'})"
        )
    approver = approval.approver.strip().lower()
    if not approver:
        raise ApprovalRefused("an approval needs a named approver")
    if any(approver.startswith(prefix) for prefix in NON_HUMAN_APPROVER_PREFIXES):
        raise ApprovalRefused(f"'{approval.approver}' is not an operator identity; the agent may not approve itself")

    if not approval.approved:
        return ApprovalRecord(
            candidate_id=candidate.lesson_id,
            decision="REJECTED",
            approver=approval.approver,
            rationale=approval.rationale,
            eval_decision=eval_verdict.decision,
            independent_task_refs=list(eval_verdict.treatment.trace_refs),
        )

    validated = PromotionGate.promote(
        candidate,
        independent_task_refs=list(eval_verdict.treatment.trace_refs),
        regression_test_ref=approval.regression_test_ref,
        user_confirmed=True,
    )
    return ApprovalRecord(
        candidate_id=candidate.lesson_id,
        decision="APPROVED",
        approver=approval.approver,
        rationale=approval.rationale,
        eval_decision=eval_verdict.decision,
        independent_task_refs=list(eval_verdict.treatment.trace_refs),
        validated_lesson=validated,
    )


# --- stage 6: version pin ----------------------------------------------------


class VersionPin(StrictModel):
    pin_id: StrictStr
    candidate_id: StrictStr
    content_digest: StrictStr
    version: StrictStr
    supersedes: StrictStr | None = None


def pin_version(record: ApprovalRecord, *, version: str, supersedes: str | None = None) -> VersionPin:
    """Anchor an approved lesson to its exact content hash."""
    if record.decision != "APPROVED" or record.validated_lesson is None:
        raise PinRefused(f"candidate '{record.candidate_id}' was not approved; there is nothing to pin")
    if not version:
        raise PinRefused("a pin needs a version label")
    digest = canonical_digest(record.validated_lesson)
    return VersionPin(
        pin_id=f"pin-{digest[:16]}",
        candidate_id=record.candidate_id,
        content_digest=digest,
        version=version,
        supersedes=supersedes,
    )


# --- stage 7: shadow / canary state machine ---------------------------------


class CanaryPhase(str, Enum):
    SHADOW = "shadow"
    CANARY = "canary"
    PROMOTED = "promoted"
    ROLLED_BACK = "rolled_back"


#: Total by construction: every phase lists exactly what it may become.
CANARY_TRANSITIONS: dict[CanaryPhase, frozenset[CanaryPhase]] = {
    CanaryPhase.SHADOW: frozenset({CanaryPhase.CANARY, CanaryPhase.ROLLED_BACK}),
    CanaryPhase.CANARY: frozenset({CanaryPhase.PROMOTED, CanaryPhase.ROLLED_BACK}),
    CanaryPhase.PROMOTED: frozenset({CanaryPhase.ROLLED_BACK}),
    CanaryPhase.ROLLED_BACK: frozenset(),
}


class CanaryState(StrictModel):
    pin_id: StrictStr
    phase: CanaryPhase
    history: list[StrictStr]


class CanaryObservation(StrictModel):
    """One window of rollout telemetry, with UNKNOWN in its own column."""

    population: StrictInt
    observed: StrictInt
    unknown: StrictInt
    regressions: StrictInt = 0
    evidence_refs: list[StrictStr] = []

    @model_validator(mode="after")
    def _counts_must_fit_the_population(self) -> "CanaryObservation":
        if self.observed + self.unknown > self.population:
            raise ValueError(
                f"observed({self.observed}) + unknown({self.unknown}) exceeds population({self.population})"
            )
        return self


def enter_shadow(pin: VersionPin, *, reason: str = "approved for shadow") -> CanaryState:
    """The only entry point: a pinned lesson starts observing, mutating nothing."""
    return CanaryState(pin_id=pin.pin_id, phase=CanaryPhase.SHADOW, history=[f"pin->shadow: {reason}"])


def advance(state: CanaryState, *, to: CanaryPhase, reason: str) -> CanaryState:
    """One legal transition, or a refusal naming the illegal pair."""
    if to not in CANARY_TRANSITIONS[state.phase]:
        raise TransitionRefused(f"{state.phase.value} -> {to.value} is not an allowed transition")
    return state.model_copy(
        update={"phase": to, "history": [*state.history, f"{state.phase.value}->{to.value}: {reason}"]}
    )


def promote(state: CanaryState, observation: CanaryObservation, *, reason: str = "canary window clean") -> CanaryState:
    """Leave the canary window for good -- only with an observed, regression-free window."""
    if state.phase is not CanaryPhase.CANARY:
        raise TransitionRefused(f"promote is only reachable from canary, not from {state.phase.value}")
    if observation.observed == 0:
        raise PromotionRefused("no observed canary outcome: an unobserved window is not a clean window")
    if observation.regressions > 0:
        raise PromotionRefused(f"{observation.regressions} regression(s) observed in the canary window")
    return advance(state, to=CanaryPhase.PROMOTED, reason=reason)


def rollback(state: CanaryState, *, reason: str) -> CanaryState:
    """The one-way exit. Reachable from every live phase, terminal afterwards."""
    if state.phase is CanaryPhase.ROLLED_BACK:
        raise TransitionRefused("rolled_back is terminal")
    return advance(state, to=CanaryPhase.ROLLED_BACK, reason=reason)


# --- stage 8: auditable artifacts + idempotent replay -----------------------


class StageArtifact(StrictModel):
    """One stage's auditable record: what went in, what came out, what was decided."""

    stage: StrictStr
    input_digest: StrictStr
    output_digest: StrictStr
    decision: StrictStr
    detail: dict[str, StrictStr] = {}


class ArtifactWrite(StrictModel):
    stage: StrictStr
    input_digest: StrictStr
    output_digest: StrictStr
    path: StrictStr
    wrote: StrictBool


class ArtifactJournal:
    """An append-only directory of stage artifacts, idempotent by construction.

    The file name is ``<stage>__<input_digest[:16]>.json``, so replaying a stage
    with the same input targets the same file. Identical bytes -> a no-op
    (``wrote=False``); *different* bytes for the same input is a determinism bug
    and raises instead of silently overwriting the earlier evidence.
    """

    def __init__(self, root: str | Path):
        self.root = Path(root)

    def path_for(self, stage: str, input_digest: str) -> Path:
        return self.root / f"{stage}__{input_digest[:16]}.json"

    def record(self, artifact: StageArtifact) -> ArtifactWrite:
        self.root.mkdir(parents=True, exist_ok=True)
        path = self.path_for(artifact.stage, artifact.input_digest)
        payload = (canonical_json(artifact) + "\n").encode("utf-8")
        if path.exists():
            if path.read_bytes() != payload:
                raise ArtifactConflict(
                    f"{path.name}: the same stage+input produced different bytes; the stage is not a function"
                )
            return ArtifactWrite(
                stage=artifact.stage,
                input_digest=artifact.input_digest,
                output_digest=artifact.output_digest,
                path=str(path),
                wrote=False,
            )
        path.write_bytes(payload)
        return ArtifactWrite(
            stage=artifact.stage,
            input_digest=artifact.input_digest,
            output_digest=artifact.output_digest,
            path=str(path),
            wrote=True,
        )

    def read(self, stage: str, input_digest: str) -> StageArtifact | None:
        path = self.path_for(stage, input_digest)
        if not path.exists():
            return None
        return StageArtifact.model_validate(json.loads(path.read_bytes().decode("utf-8")))

    def artifacts(self) -> list[StageArtifact]:
        if not self.root.exists():
            return []
        return [
            StageArtifact.model_validate(json.loads(path.read_bytes().decode("utf-8")))
            for path in sorted(self.root.glob("*.json"))
        ]


def record_stage(
    journal: ArtifactJournal | None,
    stage: str,
    payload_in: Any,
    payload_out: Any,
    *,
    decision: str,
    detail: dict[str, str] | None = None,
) -> ArtifactWrite | None:
    """Persist one stage's summary when a journal was supplied; otherwise do nothing."""
    if journal is None:
        return None
    return journal.record(
        StageArtifact(
            stage=stage,
            input_digest=canonical_digest(payload_in),
            output_digest=canonical_digest(payload_out),
            decision=decision,
            detail=dict(detail or {}),
        )
    )


class PipelineRun(StrictModel):
    """The offline run's whole product. Nothing here has been applied anywhere."""

    quality: QualityReport
    clusters: ClusterReport
    proposal: LessonProposal
    presentation: list[StrictStr]
    writes: list[ArtifactWrite]


def run_pipeline(
    traces: list[VerifiedTrace],
    *,
    journal: ArtifactJournal | None = None,
    min_occurrences: int = 2,
) -> PipelineRun:
    """Stages 1-3 over a batch, each recording its own artifact when a journal is given.

    Deliberately stops before evaluation/approval/pin/rollout: those need an
    operator and an A/B design, and this function has neither.
    """
    report = quality_gate_batch(traces)
    clusters = cluster_failures(traces)
    proposal = propose_lessons(clusters, min_occurrences=min_occurrences)
    presentation = present_lessons(proposal.lessons)

    writes: list[ArtifactWrite] = []
    for stage, payload_in, payload_out, decision, detail in (
        (
            "quality_gate",
            [trace.trace_id for trace in traces],
            report,
            f"accepted={len(report.accepted)} rejected={len(report.rejected)}",
            {"unknown_dominated": str(report.unknown_dominated)},
        ),
        (
            "failure_clustering",
            report,
            clusters,
            f"clusters={len(clusters.clusters)} excluded={len(clusters.excluded)}",
            {},
        ),
        (
            "lesson_candidate",
            clusters,
            proposal,
            f"candidates={len(proposal.lessons)}",
            {"min_occurrences": str(min_occurrences)},
        ),
    ):
        write = record_stage(journal, stage, payload_in, payload_out, decision=decision, detail=detail)
        if write is not None:
            writes.append(write)

    return PipelineRun(
        quality=report,
        clusters=clusters,
        proposal=proposal,
        presentation=presentation,
        writes=writes,
    )

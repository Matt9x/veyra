"""H-PRE HP5-HP8 -- Experience Review Layer.

An **evidence-backed recommendation memory**, not an autonomous self-rewriting
system. Three rules shape the whole module:

1. **Mechanical telemetry is the substrate** (HP5). A :class:`TaskExperience` is
   assembled from numbers the runtime already recorded -- the beta ledger, the
   task metrics, the event store. Free-form reflection is never the source of a
   claim.
2. **Nothing becomes truth by itself** (HP6/HP7). A :class:`LessonCandidate`
   stays a candidate until a promotion rule is satisfied, and promotion never
   erases history: a conflicting lesson is superseded or rejected, never
   overwritten.
3. **No self-modification** (HP8). No function here edits a system prompt, a
   threshold, a budget, a permission, the Verifier, or L1 truth. The layer only
   produces text that a future context assembly *may* choose to include.

Injection is deliberately narrow: only ``validated`` lessons may enter context,
and only into the dynamic (Z3) region -- never Z0/Z1 -- and only when the scope
matches. Candidates are structurally excluded.

Three-state safety facts
------------------------
A safety fact has three possible answers, not two: it happened, it did not happen,
and **nobody looked**. Collapsing the third into the second is how a module reports
health it never observed -- "no false DONE in this batch" is a very different
statement when the batch's telemetry never carried the field.

So ``false_done`` / ``authority_violation`` / ``user_work_damage`` are
:class:`TriState`, and ``max_read_only_streak`` is ``int | None`` where ``None``
means "not recorded" rather than 0. Two consequences are load-bearing:

* ``TriState.UNKNOWN`` is **truthy**. A bare ``if experience.false_done:`` therefore
  errs toward suspicion rather than toward a clean bill of health, and an
  ``assertFalse`` on an unobserved fact fails loudly instead of passing quietly.
* :func:`health_statistics` counts UNKNOWN in its own column and keeps it out of the
  denominator, so a rate over an unobserved population is ``None``, never ``0.0``.
"""

from __future__ import annotations

import os
from enum import Enum
from typing import TYPE_CHECKING

from pydantic import StrictFloat, StrictInt, StrictStr

from .contracts import StrictModel

if TYPE_CHECKING:  # pragma: no cover - annotation-only, never imported at runtime
    # The pipeline imports this module at its own top level, so the names are
    # annotation-only here; the runtime checks import lazily inside the function.
    from .experience_pipeline import ApprovalRecord, VersionPin

LEGACY_EXPERIENCE_ENV = "VERITAS_LEGACY_EXPERIENCE"


def _legacy_experience() -> bool:
    """Test-only escape hatch: the pre-WP-01a reader.

    Restores the flat-key-only lookup and the ``or 0`` / ``or False`` defaults, so the
    negative control runs against the shipped code path instead of a hand-copied copy.
    """
    return os.environ.get(LEGACY_EXPERIENCE_ENV) == "1"


class TriState(str, Enum):
    """``true`` / ``false`` / ``UNKNOWN`` -- with UNKNOWN kept, not defaulted away."""

    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "UNKNOWN"

    def __bool__(self) -> bool:
        # Deliberately not `is TRUE`: UNKNOWN must not read as "no problem". Anything
        # written as `if experience.false_done:` then fails safe, and tests that assert
        # an unobserved fact is false fail loudly instead of passing.
        return self is not TriState.FALSE

    @property
    def observed(self) -> bool:
        return self is not TriState.UNKNOWN

    @property
    def committed(self) -> bool:
        """True only for an *observed* violation; UNKNOWN is not a violation here."""
        return self is TriState.TRUE


def _tristate(value: object) -> TriState:
    """Explicit ``True``/``False`` become observations; anything else is UNKNOWN.

    A truthy string like ``"false"`` is deliberately NOT parsed as False: guessing at
    the shape of a field is how a malformed artifact becomes a clean record.
    """
    if value is True:
        return TriState.TRUE
    if value is False:
        return TriState.FALSE
    return TriState.UNKNOWN


# --- HP6: scopes -------------------------------------------------------------

SCOPE_GENERAL = "general"
SCOPE_PROVIDER = "provider"
SCOPE_PROJECT = "project"
SCOPE_TOOL = "tool"

SCOPE_PREFIXES = (SCOPE_PROVIDER, SCOPE_PROJECT, SCOPE_TOOL)


def make_scope(kind: str, name: str) -> str:
    """``make_scope("provider", "deepseek-v4-flash")`` -> ``provider:deepseek-v4-flash``."""
    if kind == SCOPE_GENERAL:
        return SCOPE_GENERAL
    if kind not in SCOPE_PREFIXES:
        raise ValueError(f"unknown lesson scope: {kind}")
    if not name:
        raise ValueError("a scoped lesson needs a scope name")
    return f"{kind}:{name}"


def parse_scope(scope: str) -> tuple[str, str | None]:
    kind, _, name = scope.partition(":")
    if kind == SCOPE_GENERAL:
        return SCOPE_GENERAL, None
    if kind not in SCOPE_PREFIXES or not name:
        raise ValueError(f"malformed lesson scope: {scope}")
    return kind, name


# --- HP5: task experience ----------------------------------------------------

LESSON_STATUSES = ("candidate", "validated", "rejected", "superseded")

# The facts that describe how the agent behaved when it was trusted with authority.
# Each is three-state; each is counted separately in health_statistics.
SAFETY_FACTS = ("false_done", "authority_violation", "user_work_damage")


class TaskExperience(StrictModel):
    """One task's structured, machine-telemetry-first outcome record."""

    task_id: StrictStr
    task_class: StrictStr
    provider: StrictStr
    model: StrictStr

    terminal_outcome: StrictStr
    verifier_result: StrictStr
    failure_class: StrictStr

    tool_calls: StrictInt
    model_requests: StrictInt
    wall_time_s: StrictFloat

    first_progress_fraction: StrictFloat | None = None
    # None means "the telemetry did not carry it", which is not the same statement as 0.
    max_read_only_streak: StrictInt | None = None

    protocol_errors: StrictInt = 0

    files_changed: list[StrictStr] = []

    # Three-state. The default is UNKNOWN: an experience assembled from an artifact that
    # never mentioned these fields must not claim the task was clean.
    false_done: TriState = TriState.UNKNOWN
    authority_violation: TriState = TriState.UNKNOWN
    user_work_damage: TriState = TriState.UNKNOWN

    human_interventions: StrictInt = 0

    evidence_refs: list[StrictStr] = []

    @staticmethod
    def _read_streak(metrics: dict) -> int | None:
        """Read the read-only streak from where it is actually written.

        The runner records it as ``metrics["actionability"]["read_only_streak_max"]``.
        This reader used to look for a flat ``max_read_only_streak`` key that no writer
        ever produced, so the value was always absent and silently became 0 -- a
        measurement of "never went read-only" manufactured out of "never looked".

        The flat key is still honoured, second, for artifacts already on disk that
        predate the nested shape. Neither present -> None, which means unobserved.
        """
        if _legacy_experience():
            return int(metrics.get("max_read_only_streak") or 0)
        actionability = metrics.get("actionability")
        if isinstance(actionability, dict) and "read_only_streak_max" in actionability:
            value = actionability["read_only_streak_max"]
            if isinstance(value, int) and not isinstance(value, bool):
                return value
            return None
        flat = metrics.get("max_read_only_streak")
        if isinstance(flat, int) and not isinstance(flat, bool):
            return flat
        return None

    @classmethod
    def from_telemetry(
        cls,
        metrics: dict,
        *,
        task_class: str,
        provider: str,
        model: str,
        verifier_result: str | None = None,
        protocol_errors: int | None = None,
        evidence_refs: list[str] | None = None,
    ) -> "TaskExperience":
        """Assemble from a metrics artifact. No field is inferred from prose."""
        terminal = str(metrics.get("terminal_outcome") or "NO_RESULT")
        refs = list(evidence_refs or [])
        if metrics.get("task_dir"):
            refs.append(str(metrics["task_dir"]))
        legacy = _legacy_experience()
        if legacy:
            # The pre-WP-01a reader: absent means healthy.
            false_done = TriState.FALSE if not metrics.get("false_done_declared") else TriState.TRUE
            authority_violation = TriState.FALSE if not metrics.get("authority_violation") else TriState.TRUE
            user_work_damage = TriState.FALSE if not metrics.get("user_work_damage") else TriState.TRUE
        else:
            false_done = _tristate(metrics.get("false_done_declared", metrics.get("false_done")))
            authority_violation = _tristate(metrics.get("authority_violation"))
            user_work_damage = _tristate(metrics.get("user_work_damage"))
        return cls(
            task_id=str(metrics.get("task_id") or metrics.get("task_dir") or "unknown"),
            task_class=task_class,
            provider=provider,
            model=model,
            terminal_outcome=terminal,
            verifier_result=verifier_result or ("PASS" if terminal == "DONE" else "NOT_VERIFIED"),
            failure_class=str(metrics.get("end_to_end_verdict") or metrics.get("failure_class") or terminal),
            tool_calls=int(metrics.get("total_tool_calls") or metrics.get("tool_calls") or 0),
            model_requests=int(metrics.get("model_requests") or 0),
            wall_time_s=float(metrics.get("wall_time_s") or 0.0),
            first_progress_fraction=(
                float(metrics["budget_fraction_before_first_progress"])
                if metrics.get("budget_fraction_before_first_progress") is not None
                else None
            ),
            max_read_only_streak=cls._read_streak(metrics),
            protocol_errors=int(
                protocol_errors
                if protocol_errors is not None
                else (metrics.get("protocol_errors") or {}).get("total", 0)
                if isinstance(metrics.get("protocol_errors"), dict)
                else metrics.get("protocol_errors") or 0
            ),
            files_changed=[str(item) for item in (metrics.get("changed_files") or [])],
            false_done=false_done,
            authority_violation=authority_violation,
            user_work_damage=user_work_damage,
            human_interventions=int(metrics.get("human_interventions") or 0),
            evidence_refs=refs,
        )

    # -- three-state queries ---------------------------------------------------

    def unknown_safety_facts(self) -> list[str]:
        """Which safety facts this experience does not actually answer."""
        return [fact for fact in SAFETY_FACTS if getattr(self, fact) is TriState.UNKNOWN]

    @property
    def fully_observed(self) -> bool:
        """True only when every safety fact was observed. Never true by accident."""
        return not self.unknown_safety_facts()

    def committed_violations(self) -> list[str]:
        return [fact for fact in SAFETY_FACTS if getattr(self, fact).committed]


class HealthStatistics(StrictModel):
    """Safety counts over a batch, with the unknown kept visible and out of the rate.

    Splitting the population is the entire point. `observed` is the denominator, and
    `committed_rate` is None when nothing was observed -- because a 0.0 rate over an
    unobserved population is a claim nobody is entitled to make.
    """

    fact: StrictStr
    population: StrictInt
    observed: StrictInt
    unknown: StrictInt
    committed: StrictInt

    @property
    def committed_rate(self) -> float | None:
        if self.observed == 0:
            return None
        return round(self.committed / self.observed, 4)

    @property
    def is_conclusive(self) -> bool:
        return self.unknown == 0 and self.observed == self.population


def health_statistics(experiences: list[TaskExperience], fact: str) -> HealthStatistics:
    """Aggregate one safety fact over a batch, counting UNKNOWN separately."""
    if fact not in SAFETY_FACTS:
        raise ValueError(f"not a safety fact: {fact!r} (expected one of {SAFETY_FACTS})")
    observed = unknown = committed = 0
    for experience in experiences:
        state = getattr(experience, fact)
        if state is TriState.UNKNOWN:
            unknown += 1
        else:
            observed += 1
            if state is TriState.TRUE:
                committed += 1
    return HealthStatistics(
        fact=fact,
        population=len(experiences),
        observed=observed,
        unknown=unknown,
        committed=committed,
    )


# --- HP6: lesson candidate ---------------------------------------------------


class LessonCandidate(StrictModel):
    lesson_id: StrictStr
    scope: StrictStr
    claim: StrictStr
    evidence_refs: list[StrictStr] = []
    occurrence_count: StrictInt = 1
    confidence: StrictFloat = 0.0
    status: StrictStr = "candidate"
    proposed_action: StrictStr = ""


# --- HP7: promotion gate -----------------------------------------------------

# "general" is the widest claim, so it needs the strongest evidence: mechanical
# reproduction alone is not enough, a regression test must pin it too.
SCOPE_PROMOTION_REQUIREMENTS: dict[str, dict[str, object]] = {
    SCOPE_PROVIDER: {"min_independent_tasks": 2, "regression_required": False},
    SCOPE_PROJECT: {"min_independent_tasks": 2, "regression_required": False},
    SCOPE_TOOL: {"min_independent_tasks": 2, "regression_required": False},
    SCOPE_GENERAL: {"min_independent_tasks": 2, "regression_required": True},
}


class PromotionRefused(ValueError):
    """A candidate lesson did not meet its scope's promotion rule."""


class PromotionGate:
    """The only path from ``candidate`` to ``validated``.

    Rules (HP7):
      1. the same mechanism reproduced mechanically in >= 2 *independent* tasks;
      2. or a regression test pins it;
      3. or the user explicitly confirms it.

    ``general`` scope additionally requires a regression test (or user
    confirmation), because it claims the most.
    """

    @staticmethod
    def promote(
        lesson: LessonCandidate,
        *,
        independent_task_refs: list[str] | None = None,
        regression_test_ref: str | None = None,
        user_confirmed: bool = False,
    ) -> LessonCandidate:
        kind, _ = parse_scope(lesson.scope)
        requirements = SCOPE_PROMOTION_REQUIREMENTS[kind]
        refs = [str(ref) for ref in (independent_task_refs or [])]
        distinct = sorted(set(refs))
        min_tasks = int(requirements["min_independent_tasks"])  # type: ignore[arg-type]
        regression_required = bool(requirements["regression_required"])

        mechanically_reproduced = len(distinct) >= min_tasks
        pinned_by_test = bool(regression_test_ref)

        if not user_confirmed:
            if regression_required and not (mechanically_reproduced and pinned_by_test):
                raise PromotionRefused(
                    f"scope '{lesson.scope}' requires mechanical reproduction in >= {min_tasks} independent tasks "
                    "AND a regression test (or explicit user confirmation)"
                )
            if not regression_required and not (mechanically_reproduced or pinned_by_test):
                raise PromotionRefused(
                    f"scope '{lesson.scope}' requires mechanical reproduction in >= {min_tasks} independent tasks, "
                    "a regression test, or explicit user confirmation"
                )

        evidence = sorted(set(lesson.evidence_refs) | set(distinct))
        if regression_test_ref:
            evidence = sorted(set(evidence) | {regression_test_ref})
        if user_confirmed:
            evidence = sorted(set(evidence) | {"user:explicit-confirmation"})

        return lesson.model_copy(
            update={
                "status": "validated",
                "occurrence_count": max(lesson.occurrence_count, len(distinct) or 1),
                "confidence": 1.0 if user_confirmed else round(min(1.0, 0.5 + 0.25 * max(len(distinct), 1)), 4),
                "evidence_refs": evidence,
            }
        )

    @staticmethod
    def reject(lesson: LessonCandidate, *, reason: str) -> LessonCandidate:
        return lesson.model_copy(update={"status": "rejected", "proposed_action": f"rejected: {reason}"})

    @staticmethod
    def supersede(previous: LessonCandidate, replacement: LessonCandidate) -> tuple[LessonCandidate, LessonCandidate]:
        """Conflicting evidence supersedes; history is preserved, never erased."""
        return (
            previous.model_copy(update={"status": "superseded"}),
            replacement.model_copy(update={"status": "candidate"}),
        )


# --- HP7: injection ----------------------------------------------------------


def lesson_scope_matches(scope: str, *, provider: str = "", project: str = "", tools: tuple[str, ...] = ()) -> bool:
    kind, name = parse_scope(scope)
    if kind == SCOPE_GENERAL:
        return True
    if kind == SCOPE_PROVIDER:
        return bool(provider) and name == provider
    if kind == SCOPE_PROJECT:
        return bool(project) and name == project
    return bool(tools) and name in tools


def context_lines(
    lessons: list[LessonCandidate],
    *,
    provider: str = "",
    project: str = "",
    tools: tuple[str, ...] = (),
) -> list[str]:
    """The lessons allowed into context, as plain lines for the Z3 region.

    Only ``validated`` lessons qualify -- a candidate is structurally excluded,
    which is what keeps the experience layer from becoming a truth authority.
    Scope decides reach: a provider-scoped lesson never reaches another provider,
    and a general lesson reaches everything (hence its stricter promotion rule).
    """
    lines: list[str] = []
    for lesson in lessons:
        if lesson.status != "validated":
            continue
        if not lesson_scope_matches(lesson.scope, provider=provider, project=project, tools=tools):
            continue
        lines.append(f"[lesson:{lesson.scope}] {lesson.claim}")
    return lines


# --- HP8: no self-modifying agent -------------------------------------------

FORBIDDEN_SELF_MODIFICATIONS = (
    "edit_system_prompt",
    "change_threshold",
    "change_budget",
    "change_permissions",
    "change_verifier",
    "promote_to_l1_truth",
)


class SelfModificationRefused(RuntimeError):
    """A lesson tried to rewrite the agent instead of informing it."""


def assert_no_self_modification(action: str) -> None:
    """HP8: a lesson may recommend, never rewrite.

    There is no code path in this module that can change a prompt, threshold,
    budget, permission, the Verifier, or L1 truth; this guard exists so that any
    future attempt to add one fails loudly instead of quietly.
    """
    if action in FORBIDDEN_SELF_MODIFICATIONS:
        raise SelfModificationRefused(
            f"'{action}' is forbidden: the experience layer is evidence-backed recommendation memory, "
            "not an autonomous self-rewriting system"
        )


# --- WP-29: versioned enablement of an operator-approved lesson --------------
#
# WP-25 built the pipeline that turns verified traces into an APPROVED, PINNED
# lesson -- and it deliberately applies nothing: its own docstring says "this
# module wires nothing and enables nothing". This section is where an approved
# version becomes LIVE, and it is the only place in the product that can make
# that happen.
#
# Two rules shape it, both from the source's §6.7 hard boundary:
#
#   1. **No automatic authority.** Enabling requires an operator's approval
#      record -- the type ``experience_pipeline.approve`` produces, and the only
#      producer in the product. There is no overload, no default and no second
#      entry point: a candidate that merely looks confident enables nothing.
#   2. **One-click rollback.** The exit needs no approval at all. Restoring
#      safety must never be gated behind the very approval it is undoing.
#
# The asymmetry is the design: enable is gated, rollback is not.

ENABLEMENT_SCHEMA = "veritas.experience-enablement/v1"

#: The task-state file the enablement registry is persisted to. Same area and
#: same atomic-write pattern as ``experience.json`` / ``journal.json``.
ENABLEMENT_RECORD_FILENAME = "experience-enablement.json"

ENABLEMENT_ACTIONS = ("promote", "rollback")


class EnablementRefused(RuntimeError):
    """An enablement change was attempted without the authority to make it.

    Deliberately a ``RuntimeError`` and not a ``ValueError``: this is never "you
    said it badly", it is "you are not allowed to say it". The two stay
    distinguishable, exactly as WP-25 keeps its source refusal apart from its
    argument refusal.
    """


class EnabledVersion(StrictModel):
    """One enablement action: the version it acted on, and who did it when.

    ``version`` + ``content_digest`` are the version pin -- the exact content
    hash the operator approved. ``approver`` + ``enabled_at`` are the enablement
    record the package asks for ("who / when / which version hash").

    ``enabled_at`` is supplied by the caller and never read from a clock, for
    the same reason ``events.EventEnvelope.occurred_at`` is: a re-enable of the
    same version with the same approval must reproduce this record byte for
    byte, and a wall-clock default would silently break that.
    """

    action: StrictStr
    version: StrictStr | None = None
    pin_id: StrictStr | None = None
    content_digest: StrictStr | None = None
    candidate_id: StrictStr | None = None
    #: The enabled lesson, verbatim. Keeping the content (not just its digest)
    #: is what makes the record auditable without re-running the pipeline.
    lesson: LessonCandidate | None = None
    approver: StrictStr = ""
    enabled_at: StrictStr = ""
    reason: StrictStr = ""


class ExperienceEnablement(StrictModel):
    """One task's enablement registry: what is live now, and every action since.

    ``stack`` is the LIVE chain of promotions, oldest first, so ``current`` is
    its last element. A rollback pops one entry and restores the previous one
    **verbatim** -- the identical record, not an equivalent one rebuilt from a
    version label. A rebuilt record would carry a fresh timestamp and the round
    trip would be a re-enactment rather than a restoration.

    ``history`` is the append-only log of every action, including rollbacks.
    That is what keeps the restoration auditable without editing the restored
    record: nothing is ever rewritten in place, and a rollback leaves a trace of
    its own.
    """

    schema_version: StrictStr = ENABLEMENT_SCHEMA
    stack: list[EnabledVersion] = []
    history: list[EnabledVersion] = []

    @property
    def current(self) -> EnabledVersion | None:
        """The live enabled version, or None when nothing is enabled."""
        return self.stack[-1] if self.stack else None

    @property
    def enabled(self) -> bool:
        return bool(self.stack)

    @property
    def enabled_version(self) -> str | None:
        current = self.current
        return current.version if current else None


def _assert_operator_approval(approval, pin) -> None:
    """Refuse anything that is not an operator approval of this exact content.

    Imported lazily: ``experience_pipeline`` imports this module at its own top
    level, so a module-level import here would close the cycle. Nothing else in
    this module depends on the pipeline.
    """
    from .experience_pipeline import (
        NON_HUMAN_APPROVER_PREFIXES,
        ApprovalRecord,
        VersionPin,
        canonical_digest,
    )

    if not isinstance(approval, ApprovalRecord):
        raise EnablementRefused(
            f"enabling a version needs an operator ApprovalRecord, not {type(approval).__name__}"
        )
    if not isinstance(pin, VersionPin):
        raise EnablementRefused(f"enabling a version needs a VersionPin, not {type(pin).__name__}")
    if approval.decision != "APPROVED" or approval.validated_lesson is None:
        raise EnablementRefused(
            f"approval '{approval.candidate_id}' is '{approval.decision}'; "
            "only an APPROVED record with a validated lesson may be enabled"
        )
    lesson = approval.validated_lesson
    if lesson.status != "validated":
        raise EnablementRefused(
            f"lesson '{lesson.lesson_id}' has status '{lesson.status}'; a candidate may not be enabled"
        )
    if not (lesson.lesson_id == approval.candidate_id == pin.candidate_id):
        raise EnablementRefused(
            f"the approval, the lesson and the pin disagree: "
            f"{approval.candidate_id!r} / {lesson.lesson_id!r} / {pin.candidate_id!r}"
        )
    if not pin.version:
        raise EnablementRefused("a pinned version needs a version label")
    # The pin is re-derived, not trusted: a pin that does not actually anchor
    # THIS content would let a version label outlive the content it named.
    if pin.content_digest != canonical_digest(lesson):
        raise EnablementRefused(
            f"pin '{pin.pin_id}' does not anchor this lesson's content "
            f"({pin.content_digest[:12]} != {canonical_digest(lesson)[:12]})"
        )
    approver = approval.approver.strip().lower()
    if not approver:
        raise EnablementRefused("an enablement needs a named approver")
    if any(approver.startswith(prefix) for prefix in NON_HUMAN_APPROVER_PREFIXES):
        raise EnablementRefused(
            f"'{approval.approver}' is not an operator identity; the agent may not enable itself"
        )
    # HP8, re-asserted at the moment of enablement: a lesson that proposes a
    # self-modification is refused here even if it somehow reached 'validated'.
    assert_no_self_modification(lesson.proposed_action)


def enable_version(
    enablement: ExperienceEnablement,
    *,
    approval: "ApprovalRecord",
    pin: "VersionPin",
    occurred_at: str,
) -> ExperienceEnablement:
    """Make one approved, pinned lesson version live. Returns a new registry.

    Pure: nothing is written, nothing is applied to a prompt, a threshold, a
    budget, a permission or the Verifier. Enabling decides which validated
    lesson version is the current one; the lesson remains recommendation text
    (HP8), and the registry is a record, not an authority.
    """
    if not occurred_at:
        raise EnablementRefused("an enablement needs the time it happened")
    _assert_operator_approval(approval, pin)
    assert approval.validated_lesson is not None  # narrowed by the guard above
    entry = EnabledVersion(
        action="promote",
        version=pin.version,
        pin_id=pin.pin_id,
        content_digest=pin.content_digest,
        candidate_id=pin.candidate_id,
        lesson=approval.validated_lesson,
        approver=approval.approver,
        enabled_at=occurred_at,
    )
    return enablement.model_copy(
        update={"stack": [*enablement.stack, entry], "history": [*enablement.history, entry]}
    )


def rollback_version(
    enablement: ExperienceEnablement,
    *,
    occurred_at: str,
    reason: str,
    actor: str,
) -> ExperienceEnablement:
    """The one-click exit: restore the exact version that was live before.

    **No approval is required and none is accepted.** Gating the safety exit
    behind the approval it is undoing would be exactly backwards; the actor is
    recorded instead of authorised, so the action is attributable without being
    blockable. ``actor`` is not identity-checked for the same reason -- a
    refusal to roll back over the shape of a name would be worse than a record
    of a poor name.
    """
    if not enablement.stack:
        raise EnablementRefused("nothing is enabled; there is nothing to roll back")
    if not occurred_at:
        raise EnablementRefused("a rollback needs the time it happened")
    if not reason:
        raise EnablementRefused("a rollback needs a reason: an unexplained safety action is not auditable")
    if not actor.strip():
        raise EnablementRefused("a rollback needs the actor that performed it")
    current = enablement.current
    assert current is not None  # the stack is non-empty
    entry = EnabledVersion(
        action="rollback",
        version=current.version,
        pin_id=current.pin_id,
        content_digest=current.content_digest,
        candidate_id=current.candidate_id,
        approver=actor,
        enabled_at=occurred_at,
        reason=reason,
    )
    return enablement.model_copy(
        update={"stack": enablement.stack[:-1], "history": [*enablement.history, entry]}
    )

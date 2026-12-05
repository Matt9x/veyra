"""Authority separation, encoded structurally.

The owner's §6 hard rule:

    "Runtime cannot represent: DONE authority, PASS authority, Evidence authority
     as writable Runtime-owned state."

A rule that lives only in a document decays — that is the whole lesson of doc 08 §10, where
TIANSHU's completion gate became a dashboard field because nothing structural depended on it.
So the rule is encoded three ways:

1. **Types the Runtime must not own are not defined here at all**, except as *read-only
   projections received from Core*. `AuthorityProjection` is frozen; it has no setters and
   its constructor is not a Runtime API.
2. **References, never content.** The Runtime carries `EvidenceRef` (an identifier) and
   `ObservationMaterial` (raw, unadjudicated). It has no type for *admitted* evidence,
   because admission is Core's act (`evidence_validity.py:161-164` — the four-conjunct
   decision). A Runtime-side "evidence" object would be a second truth.
3. **A naming tripwire.** `assert_not_authority_bearing` rejects any Runtime-owned field
   whose name suggests authority. This is the `ABI-NC1`/`ABI-NC2` control: it is deliberately
   *name-based*, so it catches the case where a developer adds a plausible-looking field
   rather than the case where they do something obviously wrong.
"""

from __future__ import annotations

from enum import Enum
from typing import Annotated, Literal, Mapping, Sequence

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Opaque = Annotated[str, StringConstraints(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9._:\-]+$")]
ShortText = Annotated[str, StringConstraints(min_length=1, max_length=2000)]


class ForbiddenAuthorityField(Exception):
    """Raised when a Runtime-owned object tries to carry authority.

    Deliberately a *contract* failure (`ABI-NC1`/`ABI-NC2`/`ABI-NC3`), not a style warning.
    """


#: Field names that would make a Runtime object authority-bearing. The list is a **control**,
#: not documentation: `assert_not_authority_bearing` runs it over every constructed runtime
#: object, so a new authority-shaped field fails the build rather than the review.
FORBIDDEN_FIELD_TOKENS: tuple[str, ...] = (
    # completion authority
    "done", "is_done", "completed", "is_complete", "can_claim_complete", "finish_ok",
    # verdict authority
    "pass", "passed", "verdict", "conclusion", "verification_status", "gate_result",
    # evidence authority
    "admitted", "admissible", "is_valid_evidence", "evidence_validity",
    # permission / criterion authority
    "allowed", "granted", "permitted", "authorized_final", "criterion_met",
    # budget authority
    "budget_remaining_authoritative", "effective_authority",
)


def assert_not_authority_bearing(
    obj: BaseModel | Mapping[str, object],
    *,
    what: str,
    core_origin: bool = False,
) -> None:
    """Reject a **Runtime-owned** object that carries an authority-shaped field.

    `ABI-NC1`: a guest that tries to send a DONE-shaped field is rejected.
    `ABI-NC2`: a guest that tries to send a PASS/verdict is rejected.

    **`core_origin=True` is the escape hatch, and it is deliberately an argument rather than a
    type check.** Core-origin messages (`DECISION`, `RECEIPT`) are *supposed* to carry verdicts —
    that is what they are for. The rule being enforced is about **who may own** the authority,
    not about whether the words may appear. Making the caller pass `core_origin=True` explicitly
    means every exemption is a visible, greppable act at the call site, rather than an implicit
    property that could drift.

    The check is on **field names**, and it is intentionally blunt. A subtler check would be
    subtler to evade, and the cost of a false positive here (renaming a field) is far below
    the cost of a false negative (a second truth).
    """
    if core_origin:
        return
    if isinstance(obj, BaseModel):
        # Every declared field, not just the set ones — a *defaulted* authority field must not
        # be able to hide behind "the caller didn't pass it".
        fields: set[str] = set(type(obj).model_fields)
    elif isinstance(obj, Mapping):
        fields = {str(k) for k in obj.keys()}
    else:
        # A duck-typed guest object. `vars` catches the attack where someone defines a
        # plausible-looking plain class rather than a model.
        fields = set(vars(obj)) if hasattr(obj, "__dict__") else set()
    for name in fields:
        low = name.lower()
        for token in FORBIDDEN_FIELD_TOKENS:
            if token == low or token in low.split("_"):
                raise ForbiddenAuthorityField(
                    f"{what} carries authority-bearing field {name!r} "
                    f"(matched {token!r}); the Runtime may not own this. If this object is a "
                    f"Core-origin message, pass core_origin=True and the exemption becomes visible."
                )


class EvidenceRef(BaseModel):
    """A **reference** to evidence. Never the evidence, and never a claim about it.

    This is the type that makes `ABI-NC3` meaningful. The Runtime can say "adjudicate this
    identifier"; it cannot say "this is evidence" — because there is no Runtime type in
    which to say it.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_id: Opaque
    #: A digest of the referenced material, so a replayed reference is detectable.
    content_digest: Opaque


class ObservationMaterial(BaseModel):
    """Raw, unadjudicated material produced by an action.

    Named *material* and not *evidence* on purpose: material becomes evidence only if Core's
    four conjuncts hold. The Runtime transmitting this is making a `FACT`-class statement
    ("here is what happened"), which Core may admit or refuse.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    source_invocation: Opaque
    #: Free-form for now; a closed union replaces this in R2 when the action lifecycle lands.
    #: It is *not* an extension bag: it carries bytes, and no verdict can be expressed here.
    payload: ShortText
    payload_digest: Opaque


class AuthorityProjection(BaseModel):
    """A **received, read-only** view of Core's authority. Not Runtime state.

    Frozen, and not constructible by any Runtime API path: it is produced by the ABI client
    from a Core response. The `authority_epoch` is Core's; the Runtime reads it and may not
    advance it.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    authority_epoch: Annotated[int, Field(ge=0)]
    allowed_paths: tuple[str, ...] = ()
    may_execute: bool
    may_delegate: bool
    budget_remaining: int | None = None


class CoreFactView(BaseModel):
    """A **received** projection of Core-side facts.

    Note `admissibility_source`: when the projection reports evidence admissibility, it names
    Core as the source. A Runtime that computed this field itself would be a second verifier;
    the field's presence with a fixed source is the trace of *who decided*.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    open_obligations: tuple[str, ...] = ()
    unproven_criteria: tuple[str, ...] = ()
    unavailable_gates: tuple[str, ...] = ()
    admissible_evidence_ids: tuple[str, ...] = ()
    inadmissible_evidence_ids: tuple[str, ...] = ()
    pending_human_requirements: tuple[str, ...] = ()
    #: R3 — the gates Core reports as **blocking**: GateResult.status == "FAIL", i.e.
    #: ``GateCoverage.blocking_checks`` under the verdict ``REPAIR_REQUIRED``.
    #:
    #: **This field is a proposal**, added under §11 step 3; see
    #: ``docs/r3/R3-ABI-PROPOSAL-FAILED-GATE.md``. It is additive with an empty default, so a
    #: Core build that does not report it reports none — no existing control's premise changes.
    #:
    #: Why it is not folded into ``unavailable_gates``: Core's own ``verifier.py`` keeps
    #: "there was nothing to check" (NOT_APPLICABLE), "we could not check" (UNAVAILABLE) and
    #: "it objected" (FAIL) apart. Collapsing FAIL onto UNAVAILABLE would make the Scheduler
    #: answer OBSERVE where §27 requires REPAIR.
    failed_gates: tuple[str, ...] = ()
    #: Fixed literal. Not a parameter, not overridable — the source of admissibility is Core
    #: or the projection is invalid. A `Literal` rather than a `str` with a default, so a
    #: wrong value is *unrepresentable* rather than merely discouraged.
    admissibility_source: Literal["CORE"] = "CORE"


class CompletionAuthority(str, Enum):
    """Who may produce a completion. One member, and it is not the Runtime.

    This enum exists so that "the Runtime cannot complete a run" has a *name* that a test can
    assert on and a log can record. `ABI-NC1` asserts the Runtime is not, and cannot become,
    the value.
    """

    CORE = "CORE"


# ======================================================================================
# R5 — the TaskAuthority projection (§6/§78/§79)
# ======================================================================================


class TaskCriterion(BaseModel):
    """One acceptance criterion **as the task states it**.

    `evidence_method` is required and has no default: a criterion whose evidence method is unknown
    is not a criterion the Runtime may render as one, and §25 of the R4 brief makes every evidence
    method survival-critical under pressure. `evidence_paths` is optional because a task may state
    a method without naming artefacts.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    criterion_id: str
    description: str
    evidence_method: str
    evidence_paths: tuple[str, ...] = ()


class TaskAuthorityProjection(BaseModel):
    """**What the task means.** Received from Core; never assembled by the Runtime.

    The owner's §6 fixes what may and may not be here, and the negative controls in §7 make both
    halves checkable. What is absent is as load-bearing as what is present:

      - no `DONE`, no verdict, no gate result, no evidence admissibility, no current proof state —
        those are `AUTHORITY`'s, `OBLIGATIONS`' and `COUNTERS`' subjects, and a task projection that
        carried a verdict would be a second decider;
      - no `core_origin` flag, and no caller-supplied exemption (§79). `origin` is a fixed literal,
        like `CoreFactView.admissibility_source`, so "this came from Core" is a property of the
        *type* rather than a claim a caller makes about itself. That is the strongest form available
        without a Core change, and it is what makes TA-NC4 checkable structurally.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    spec_ref: str
    spec_version: int
    #: The per-task authority revision. `""` when the source cannot state one — and an empty value is
    #: never read as "unchanged" (§27's rule, carried from R4).
    authority_revision: str = ""
    criteria: tuple[TaskCriterion, ...] = ()
    allowed_paths: tuple[str, ...] = ()
    must_not_modify: tuple[str, ...] = ()
    #: Fixed literal. Not a parameter, not overridable: the origin of task authority is Core, or the
    #: projection is not one. A `Literal` so a wrong value is unrepresentable rather than discouraged.
    origin: Literal["CORE"] = "CORE"


class TaskAuthorityResult(BaseModel):
    """The typed answer to the projection request. `UNAVAILABLE` is a first-class outcome.

    §80 requires an unavailable projection to *block* an effectful resume rather than fall back to
    a snapshot, a previous prompt or model memory — so unavailability is a value the caller must
    handle, not an exception it can swallow into a default.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    available: bool
    unavailable_reason: str = ""
    projection: TaskAuthorityProjection | None = None

    def require(self) -> TaskAuthorityProjection:
        """The projection, or a typed refusal. Callers that need it must say so explicitly."""
        if not self.available or self.projection is None:
            raise AuthorityUnavailable(
                self.unavailable_reason or "the TASK_AUTHORITY projection is unavailable"
            )
        return self.projection


class AuthorityUnavailable(RuntimeError):
    """The canonical task-authority source could not be read (§29/§80).

    Raised rather than returned, for the same reason Core raises `ReplayRefused`: a recovery branch
    that must not continue on a fallback should fail loudly, not be able to continue by forgetting
    to check a boolean.
    """

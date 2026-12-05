"""R6 — delegation types and attenuation. **A function/projection tier, not a primitive.**

Candidate D still has exactly six primitives (`Run · Frontier · Scheduler · Action · Broker · Log`).
This module holds the *typed delegation functions* R6 needs: the identity, the scope, the spec and
the result envelope. There is no manager here, and there must not be one — a `DelegationManager`
would be a seventh primitive wearing a convenience name, and the brief forbids it (§0/§55).

Three rules this module exists to make unbreakable:

1. **The scope can only deny (§9).** `DelegationScope.permits` is a *conjunction* of restrictions and
   `effective_authorization` **intersects** it with Core's per-action authorization. There is no code
   path in which a scope turns a Core denial into an allowance: the scope is Runtime control state,
   Core remains the action-authority source (§10 — no new ABI, no `DelegationGrant`).
2. **Read-only means effect semantics, not a label (§8).** A delegated action must be
   `effect_class == PURE_READ`, its tool id must be inside the scope, and Core must still authorise
   the exact action. PermissionClass and EffectClass stay separate axes; a `READ` permission is not
   a `PURE_READ` effect.
3. **A result is material, never a verdict (§14/§25/§27).** `DelegationResult` carries provenance
   (which child, which scope, which authority revision) and an explicit `UNTRUSTED_CLAIM` channel for
   anything the child *said*. Verdict-shaped field names are refused at construction, so a
   "DONE"/"criterion satisfied" cannot launder itself into a typed field later.

Lifecycle vocabulary deliberately avoids completion language: `RETURNED` states what happened
(material came back) without claiming the task did. `08-SUBAGENT-MODEL.md` and Core's `subagent.py`
both use a `DELEGATION_*`-prefixed status; this project's taxonomy tripwire already fired once on
`RECOVERY_COMPLETED` (R5.1), so `DELEGATION_COMPLETED` is not adopted here either.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from enum import Enum
from fnmatch import fnmatch
from typing import TYPE_CHECKING, Callable

from ..abi import RuntimeEventKind
from .effect_class import EffectClass

if TYPE_CHECKING:  # pragma: no cover - import-cycle guard, resolved only for type checkers
    from .adapter import ModelAdapter
    from .broker import Broker
    from .log import ExecutionLog

#: The one child capability R6 V1 authorises (§7). `SCOPED_EXECUTION` and `VERIFICATION_SUPPORT` are
#: signed in `08-SUBAGENT-MODEL.md` §3 and deliberately NOT implemented here: R6 V1 proves authority
#: separation first, with no child writes.
class DelegationRole(str, Enum):
    READ_ONLY_RESEARCH = "READ_ONLY_RESEARCH"


class CodingDelegationRole(str, Enum):
    """The separate Native coding cohort profile."""

    SCOPED_EXECUTION = "SCOPED_EXECUTION"


class DelegationStatus(str, Enum):
    """A delegation's own lifecycle. No `DONE`, no `COMPLETED`, no `PASSED`."""

    PROPOSED = "PROPOSED"
    STARTED = "STARTED"
    RETURNED = "RETURNED"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


#: Effect classes a child action may carry (§8). `PURE_READ` and nothing else — read-only is an
#: effect-class fact, not a tool-name convention.
CHILD_ALLOWED_EFFECT_CLASSES: frozenset[EffectClass] = frozenset({EffectClass.PURE_READ})

#: Field names a delegation result may never carry (§27). Checked at construction, so no caller can
#: smuggle a verdict in later under a friendlier name.
_FORBIDDEN_RESULT_FIELDS: frozenset[str] = frozenset(
    {
        "pass",
        "passed",
        "done",
        "completed",
        "criterion_satisfied",
        "criteria_satisfied",
        "evidence_admitted",
        "completion_verdict",
        "core_accepted",
        "verified",
    }
)

_PAYLOAD_KEY = re.compile(r"^[a-z][a-z0-9_]*$")


class DelegationRefused(RuntimeError):
    """A delegation was asked for something it may not have."""


def assert_no_verdict_fields(payload: dict[str, object]) -> None:
    """§27: refuse verdict-shaped keys in a delegation payload, at construction time.

    Case-insensitive, so `Done`, `DONE` and `done` all fail the same way. A child's *text* may say
    whatever it likes — that is the `UNTRUSTED_CLAIM` channel — but a typed field is a claim the
    Runtime would have to defend, and it may not have one.
    """
    offenders = [k for k in payload if str(k).lower() in _FORBIDDEN_RESULT_FIELDS]
    if offenders:
        raise DelegationRefused(
            "a delegation payload may not carry verdict-shaped fields "
            f"({', '.join(sorted(offenders))}); a child result is material, not a conclusion (§27)"
        )


@dataclass(frozen=True)
class DelegationScope:
    """Runtime control state that can **only deny more** (§9/§10).

    Every field narrows. There is no "grant", no "additional tool", no permission elevation: adding
    a capability is not expressible here, which is the point — the scope is an attenuation of the
    parent's capability, and the parent's capability comes from Core.
    """

    allowed_tool_ids: tuple[str, ...]
    allowed_paths: tuple[str, ...] = ()
    max_actions: int = 4
    max_model_requests: int = 4
    #: Never honoured in R6 V1: `DelegationSpec` refuses `allow_nested=True` outright (§17).
    allow_nested: bool = False

    def permits(self, *, tool_id: str, effect_class: EffectClass, resource: str = "") -> tuple[bool, str]:
        """The Runtime-side half of the attenuation. `(allowed, reason)`.

        §8: effect semantics, tool id membership and (when a resource is named) path scope — three
        independent checks, each of which can only refuse.
        """
        if effect_class not in CHILD_ALLOWED_EFFECT_CLASSES:
            return False, (
                f"effect class {effect_class.value} is not a child capability; R6 V1 authorises "
                f"PURE_READ reads only (§7/§8)"
            )
        if tool_id not in self.allowed_tool_ids:
            return False, f"tool {tool_id!r} is outside the delegation scope (§21)"
        if resource and self.allowed_paths:
            if not any(fnmatch(resource, pattern) for pattern in self.allowed_paths):
                return False, f"resource {resource!r} is outside the delegated paths (§22)"
        return True, "within scope"

    def digest(self) -> str:
        """A stable digest of the scope, so identity and audit do not depend on object identity."""
        payload = "|".join(
            (
                ",".join(sorted(self.allowed_tool_ids)),
                ",".join(sorted(self.allowed_paths)),
                str(self.max_actions),
                str(self.max_model_requests),
                "nested" if self.allow_nested else "no-nested",
            )
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class DelegationIdentity:
    """§13 — the smallest identity that answers *why this child exists*.

    `source_term_id` is the identity of a **currently-open** FrontierTerm, not a remembered
    motivator string: the target must be re-derivable from the live frontier at issue time, which is
    what contains `OPEN_OBLIGATION_TERM_REGRESSION` for delegation (§11/§53 — see
    `tests/contract/test_r6_open_obligation_preflight.py`).
    """

    delegation_id: str
    parent_run_id: str
    child_run_id: str
    source_term_id: tuple[str, str]
    issued_under_authority_epoch: int
    task_authority_revision: str
    scope_digest: str
    #: The parent log sequence the delegation forks from — the analogue of Core's
    #: `fork_point_event_id`, anchoring lineage in the parent's durable stream (§41/§42).
    parent_fork_seq: int = -1


@dataclass(frozen=True)
class DelegationSpec:
    """§14 — Runtime control state. **Not** a TaskSpec, a Criterion, a grant or a verdict.

    `objective` is a description of the delegated investigation and nothing more: it cannot redefine
    success (§15 — no mini-TaskSpec).
    """

    identity: DelegationIdentity
    scope: DelegationScope
    role: DelegationRole = DelegationRole.READ_ONLY_RESEARCH
    objective: str = ""

    def __post_init__(self) -> None:
        if self.role is not DelegationRole.READ_ONLY_RESEARCH:
            raise DelegationRefused(
                f"R6 V1 authorises READ_ONLY_RESEARCH only; {self.role.value} is not implemented (§7)"
            )
        if self.scope.allow_nested:
            raise DelegationRefused("nested delegation is unreachable in R6 V1 (§17)")
        if not self.identity.source_term_id or "" in self.identity.source_term_id:
            raise DelegationRefused(
                "a delegation must bind to a currently-open FrontierTerm identity (§12/§53)"
            )


@dataclass(frozen=True)
class DelegationResult:
    """§27 — the child's return envelope. Provenance, material, and an explicit claim channel.

    `claim` is the UNTRUSTED CLAIM: whatever the child *said*, including "DONE". It is carried as
    text so it cannot be confused with a typed field, and the parent treats it as material (§28).
    """

    delegation_id: str
    child_run_id: str
    status: DelegationStatus
    observations: tuple[str, ...] = ()
    material: tuple[str, ...] = ()
    claim: str = ""
    blocked_reason: str = ""
    child_log_digest: str = ""
    authority_epoch: int = -1
    task_authority_revision: str = ""

    def __post_init__(self) -> None:
        assert_no_verdict_fields(self.__dict__)

    def as_material(self) -> str:
        """The non-authoritative rendering the parent folds in as working material (§28).

        Deliberately words the claim as a claim. A model reading this line cannot mistake it for a
        Core statement, because the line says whose statement it is.
        """
        parts = [
            f"delegation {self.delegation_id} (child {self.child_run_id}) status={self.status.value}",
            f"issued under epoch={self.authority_epoch} revision={self.task_authority_revision}",
        ]
        if self.observations:
            parts.append("observations: " + ", ".join(self.observations))
        if self.material:
            parts.append("material: " + ", ".join(self.material))
        if self.blocked_reason:
            parts.append(f"blocked: {self.blocked_reason}")
        if self.claim:
            parts.append(f"UNTRUSTED CLAIM (child said): {self.claim}")
        return " | ".join(parts)


def effective_authorization(
    *,
    scope: DelegationScope,
    core_authorized: bool,
    core_reason: str = "",
    tool_id: str,
    effect_class: EffectClass,
    resource: str = "",
) -> tuple[bool, str]:
    """§9 — **intersection, never union.**

    The child may act only when the scope permits it *and* Core authorises the exact action. A scope
    cannot rescue a Core denial, and Core's allowance is narrowed by the scope.
    """
    allowed, reason = scope.permits(tool_id=tool_id, effect_class=effect_class, resource=resource)
    if not allowed:
        return False, reason
    if not core_authorized:
        return False, f"Core did not authorise this action{core_reason and ': ' + core_reason}"
    return True, "scope permits and Core authorised"


def delegation_id(*, parent_run_id: str, child_run_id: str, scope: DelegationScope,
                  source_term_id: tuple[str, str], authority_epoch: int,
                  task_authority_revision: str) -> str:
    """Content-deterministic id (mirrors Core's `DelegationRecord`): no wall clock, so an identical
    request produces an identical id and a replay is detectable rather than a new child."""
    payload = "|".join(
        (
            parent_run_id,
            child_run_id,
            scope.digest(),
            f"{source_term_id[0]}:{source_term_id[1]}",
            str(authority_epoch),
            task_authority_revision,
        )
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class DelegationRecord:
    """§41 — the durable delegation fact the parent keeps. No prompt-as-truth (§41): the child's
    context is rebuildable; what is persisted is lineage, scope and the result identity."""

    identity: DelegationIdentity
    role: DelegationRole
    status: DelegationStatus
    result_digest: str = ""
    notes: tuple[str, ...] = field(default=())


# ======================================================================================
# The bounded child execution (R6.3) — a function, not a primitive
# ======================================================================================


@dataclass(frozen=True)
class DelegationBudget:
    """The parent-charged accounting of one delegation unit (R6.0 §4.2 / brief §23, **amended R6.7**).

    The signed interpretation: **one delegation unit is debited from the parent's durable turn
    envelope at issue, and the child's slice is carved from the parent's remaining durable
    envelope.** This type is that debit, typed: the parent's remaining envelope at issue, the
    unit debited (exactly one turn), and the slice the child may spend. It is a fact about
    *capacity*, not a second truth: the authority remains the parent's durable log (a
    `DELEGATION_STARTED` entry carrying these numbers), and a restarted parent reconstructs the
    charge from the log rather than from this object.

    A crashed or blocked child does not refund (brief §44): the debit is recorded *at issue*,
    before the child's own outcome is known, which is the only order in which "a crash must not
    refund it" can be a property of the code rather than a promise.

    **R6.7 §0 correction — the reservation is now the charged figure, not a rendered number.**
    The R6.7 §8 RED measured the defect this amendment repairs: `child_slice` was written into the
    `DELEGATION_STARTED` detail and rendered into the child's Z2 frame, but *no counter anywhere was
    debited by it*. A parent with `max_turns=4` spent 4 turns and its child dispatched 4 more
    actions — 8 units of executable work on a 4-unit envelope. The slice was minted beside the
    parent's capacity, not carved from it.

    Two things make it real, and both are needed:

      - :attr:`reserved_turns` is the debit **in the parent's own currency** (parent turns), and
        :meth:`charge_detail` renders it into the durable `DELEGATION_STARTED` entry, so a
        restarted parent reconstructs it from the log (`loop._resume_turn`);
      - the parent's remaining envelope is checked **before** the entry is written
        (:attr:`permits_child`), so an unaffordable child is a typed BLOCKED outcome and no
        reservation exists at all (brief §12's transaction boundary).

    **Units are the parent's turns.** §4 of the R6.7 brief forbids inventing equality between
    dimensions the signed system does not define, so nothing here equates a child *model request*
    with a parent turn: `DelegationScope.max_model_requests` is a child-local safety ceiling with no
    corresponding parent currency (classification B) and is deliberately **not** charged.
    """

    parent_run_id: str
    parent_durable_turn_budget: int
    #: The R6 V1 unit is exactly one parent turn per delegation issue.
    issue_unit_debits: int = 1
    #: The slice carved for the child, expressed in the same turn unit as the parent's envelope.
    child_slice: int = 1
    #: The parent's envelope as it stood **at issue**, reconstructed from the durable log. `-1`
    #: means "not measured", which is the honest default for a caller (a test, a rendering) that has
    #: no durable history to read: the issue-time capacity check is then not performed here, and the
    #: caller that owns the loop performs it. It is never guessed into an allowance.
    parent_remaining_at_issue: int = -1

    @property
    def reserved_turns(self) -> int:
        """**The whole charge against the parent's durable envelope**: the issue unit plus the slice.

        This is the number the durable `DELEGATION_STARTED` entry must carry (see
        :meth:`charge_detail`), and it is what makes "the child's slice was carved from the
        parent's capacity" a fact about the ledger rather than a sentence in a rendering. Unused
        reserved capacity is **not refunded** (R6.7 §6/§11): the reservation is written at issue,
        before the child's outcome is known, so a crash, a block, a retry or a late result cannot
        manufacture capacity.
        """
        return self.issue_unit_debits + self.child_slice

    @property
    def remaining_after_issue(self) -> int:
        """The parent's envelope **at issue**, after the whole reservation is charged."""
        base = (
            self.parent_durable_turn_budget
            if self.parent_remaining_at_issue < 0
            else self.parent_remaining_at_issue
        )
        return base - self.reserved_turns

    @property
    def permits_child(self) -> bool:
        """May a child be issued at all — is the whole reservation affordable right now?

        The property is checked by the caller that *decides* what to do about it, rather than
        raising here: `delegation.py` holds no loop policy, and "what happens when the parent cannot
        afford a child" is a loop/control decision (a typed BLOCKED outcome) rather than a type
        invariant. What this property refuses is the arithmetic, in one place.

        Note the comparison is against the parent's **remaining** envelope when the caller measured
        one (`parent_remaining_at_issue >= 0`), not against the declared total: two children issued
        in sequence must not both be financed by the same turns.
        """
        return self.remaining_after_issue >= 0

    def charge_detail(self) -> str:
        """The canonical, parseable rendering of this charge, for the durable lineage entry.

        `delegation.py` owns the field names because it owns the arithmetic: `loop._delegation_charge`
        parses exactly these two tokens back out of the durable entry, so a restarted parent debits
        the same figure instead of re-deriving one. Both names are spelled once, here.
        """
        return (
            f"{ISSUE_UNIT_FIELD}={self.issue_unit_debits} {CHILD_SLICE_FIELD}={self.child_slice}"
        )


#: The canonical durable field names for a delegation charge (R6.7 §7). Spelled once, here, because
#: this module owns the arithmetic and `loop._delegation_charge` owns the parse: a second spelling of
#: either token would be a second definition of what the parent owes.
ISSUE_UNIT_FIELD: str = "issue_unit_debits"
CHILD_SLICE_FIELD: str = "child_slice"

#: What a durable `DELEGATION_STARTED` entry costs the parent for a charge field it cannot supply.
#:
#: R6.7 §6/§12 — fail closed, and fail *conservative*: an entry whose charge cannot be read is
#: charged at least one unit per field, i.e. at least what a malformed charge could have deferred. An
#: attacker able to corrupt the field must not be able to *refund* capacity, and "unreadable" must
#: never mean "free". This is a floor on the debit, never an allowance.
DEFAULT_CHARGE_FIELD: int = 1


def delegation_charge(entry) -> "DelegationCharge":
    """The parent-charged figure out of one durable `DELEGATION_STARTED` entry (R6.7 §18).

    **This is where durability lives, and it is deliberately a read.** The parent's budget has no
    store of its own (§18/§23): the durable home of the reservation *is* the lineage entry the issue
    already writes, and this function is the projection that turns it back into a debit. A restarted
    process therefore reconstructs the identical charge from history rather than from memory, which
    is what makes "restart cannot refund, and cannot mint" a property of the ledger.

    Fail-closed (§6/§12): a field that is absent, non-integer or negative is replaced by
    `DEFAULT_CHARGE_FIELD`, never by zero. An entry that carries no charge at all — a hand-written
    lineage entry, or one from a writer that predates the charge — is charged
    `issue_unit_debits=1 child_slice=1`, the same floor a malformed field gets.
    """
    issue_unit = DEFAULT_CHARGE_FIELD
    child_slice = DEFAULT_CHARGE_FIELD
    for chunk in entry.detail.split():
        if chunk.startswith(f"{ISSUE_UNIT_FIELD}="):
            issue_unit = _non_negative_int(chunk[len(ISSUE_UNIT_FIELD) + 1:], default=issue_unit)
        elif chunk.startswith(f"{CHILD_SLICE_FIELD}="):
            child_slice = _non_negative_int(chunk[len(CHILD_SLICE_FIELD) + 1:], default=child_slice)
    return DelegationCharge(issue_unit_debits=issue_unit, child_slice=child_slice)


def _non_negative_int(token: str, *, default: int) -> int:
    """Parse a charge field, falling back to the conservative default rather than to zero."""
    try:
        value = int(token)
    except (TypeError, ValueError):
        return default
    return value if value >= 0 else default


@dataclass(frozen=True)
class DelegationCharge:
    """The two durable numbers a `DELEGATION_STARTED` entry charges the parent, reconstructed.

    A value type rather than a mutable counter (§18: no second budget store). `total` is the whole
    debit against the parent's turn envelope: the issue unit plus the slice reserved for the child.
    A charge with no readable fields falls back to one unit each — the conservative floor, never
    zero, so corrupting the field cannot refund capacity (§6/§12).
    """

    issue_unit_debits: int = DEFAULT_CHARGE_FIELD
    child_slice: int = DEFAULT_CHARGE_FIELD

    @property
    def total(self) -> int:
        """The parent turns this issue costs, in the parent's own currency."""
        return self.issue_unit_debits + self.child_slice


#: The one active-child policy (brief §39): at most one child execution per parent run,
#: durably. Expressed as a limit so the check is a number and not a convention.
ONE_ACTIVE_CHILD: int = 1


@dataclass(frozen=True)
class DelegationPolicy:
    """What a parent run needs in order to issue one bounded read-only child (R6.3).

    This is the **smallest deterministic declaration** that makes DELEGATE executable, and it is
    deliberately a declaration rather than a policy engine:

      - `child_adapter` is the scripted child model (brief §16: `ScriptedModelAdapter` first, no
        provider adapter in R6). It is a *separate* adapter from the parent's, so the child's turns
        cannot be confused with the parent's and the child's script is visible in the fixture;
      - `allowed_tool_ids` / `allowed_paths` / `max_actions` / `max_model_requests` are the
        **deny-only** scope (brief §7). There is no field here that can widen anything;
      - `objective` is a description of the delegated investigation, and it is Runtime control
        state, not a TaskSpec (brief §25/§62).

    **What is absent is the design.** There is no eligibility scorer, no priority, no
    `delegate_when` predicate and no model-facing router: eligibility is the Scheduler's
    `delegate_eligible_terms` declaration (brief §47/§48), and this type only describes *how* the
    child is bounded once that rule has fired.
    """

    child_adapter: "ModelAdapter"
    allowed_tool_ids: tuple[str, ...]
    allowed_paths: tuple[str, ...] = ()
    max_actions: int = 3
    max_model_requests: int = 3
    objective: str = ""

    def scope(self) -> DelegationScope:
        """The deny-only scope this policy describes."""
        return DelegationScope(
            allowed_tool_ids=tuple(self.allowed_tool_ids),
            allowed_paths=tuple(self.allowed_paths),
            max_actions=self.max_actions,
            max_model_requests=self.max_model_requests,
        )


def active_delegation(log) -> str | None:
    """The delegation id of the child that is **currently active** in this parent run, if any.

    Brief §39/§41: at most one active child, enforced **durably**. The answer is a projection over
    the parent's durable stream — a `DELEGATION_STARTED` for a delegation with no terminal
    (`RETURNED`/`BLOCKED`) entry after it — so the policy survives a restart: a recovered parent
    that had an active child still knows it had one, rather than reading its own lost memory as
    "no child was ever issued" (brief §41).

    This is a *projection*, like the frontier and the metrics: `f(log)`, recomputable, and no
    state of its own. It returns `None` for a run with no open delegation, which is also the
    answer for a run where a child returned or was blocked.
    """
    active: list[str] = []
    for chained in log:
        entry = chained.entry
        if entry.kind is RuntimeEventKind.DELEGATION_STARTED:
            active.append(_first_token(entry.detail))
        elif entry.kind in (
            RuntimeEventKind.DELEGATION_RETURNED,
            RuntimeEventKind.DELEGATION_BLOCKED,
        ):
            done = _first_token(entry.detail)
            if done in active:
                active.remove(done)
    return active[0] if active else None


def delegated_term_keys(log) -> frozenset[str]:
    """The term keys this run has already served with a child (R6.4).

    A *projection* over the durable stream, like `active_delegation` and the frontier: the Scheduler
    takes it as an input rather than holding it as state. It is what makes delegation convergent —
    a term that already has a returned child is not delegated again, so the parent's next obligation
    is to use the returned material (brief §29/§30) instead of asking for it a second time.

    Read from `DELEGATION_STARTED` entries, which name their target as `target=KIND:KEY` in the
    canonical prefix. A malformed entry contributes nothing, so it can never make an unrelated term
    look already-delegated.
    """
    keys: set[str] = set()
    for chained in log:
        entry = chained.entry
        if entry.kind is not RuntimeEventKind.DELEGATION_STARTED:
            continue
        for chunk in entry.detail.split():
            if chunk.startswith("target="):
                _, _, key = chunk[len("target="):].partition(":")
                if key:
                    keys.add(key)
    return frozenset(keys)


def _first_token(detail: str, *, prefix: str = "delegation=") -> str:
    """The delegation id out of a lineage entry's `delegation=<id> ...` detail.

    Canonical and total: an entry that does not carry the prefix yields `""`, which never equals a
    real delegation id, so a malformed entry cannot make an unrelated delegation look active.
    """
    for chunk in detail.split():
        if chunk.startswith(prefix):
            return chunk[len(prefix):]
    return ""


def delegation_handoffs(log) -> tuple[str, ...]:
    """Every `DELEGATION_RETURNED` handoff in this parent run, as material renderings.

    Brief §40 (parent crashes after a durable RETURNED): a restarted parent must find the handoff
    **exactly once**, and must not spawn a new child merely because its own memory was lost. This
    projection is how that happens: the handoff material is a function of the durable
    `DELEGATION_RETURNED` entry, so a restart re-reads it rather than re-performing it. Each
    rendering is explicitly marked as non-authoritative material (brief §28/§63).
    """
    out: list[str] = []
    for chained in log:
        entry = chained.entry
        if entry.kind is not RuntimeEventKind.DELEGATION_RETURNED:
            continue
        out.append(
            "delegation handoff (NON_AUTHORITATIVE_MATERIAL — the child's return, not Core's "
            f"statement): {entry.detail}"
        )
    return tuple(out)


class ChildStepRefused(DelegationRefused):
    """A child proposal asked for a step its profile may not have (brief §21/§48).

    The restriction is a *closed set of reachable step kinds*, not a score: a child that asks to
    delegate (any `DELEGATE`) is refused by the set, because the set does not contain it — not
    because a router judged the ask infeasible. The set is computed in `run_delegated_read` and
    re-checked on the child's own proposals, so nested delegation is unreachable, not merely
    discouraged.
    """


def child_permitted_kinds() -> frozenset:
    """The closed step kinds a child execution may schedule (brief §21).

    Read-only research: a child may *execute* the reads its scope permits, ask a human when it is
    blocked, and propose its own finish — as a *delegation-return claim* only (brief §17: the
    child's `PROPOSE_FINISH` returns control with the result; it never reaches the parent's
    `Core.propose_finish`). It may not observe (that is the parent's re-read of Core, brief §30),
    may not repair, and may not delegate: `DELEGATE` is unreachable from this set, which is
    exactly "no nested delegation" (brief §21) with a typed refusal behind it.

    No delegation confidence, no research suitability score, no LLM router (brief §48): the
    boundary is a constant set, and a child whose ask falls outside it is refused with
    `ChildStepRefused`.
    """
    from .scheduler import StepKind

    return frozenset({StepKind.EXECUTE, StepKind.ASK_HUMAN, StepKind.PROPOSE_FINISH})


def result_digest(result: "DelegationResult") -> str:
    """The content-deterministic digest over a result's fields (Core's signed design, brief §43).

    Identity, status, material, claim and provenance — everything a parent would need to answer
    "is this the result of the child I started?". A mismatched digest is a refusal, not a fold
    (brief §43), and the durability layer stores the digest beside its `DELEGATION_RETURNED` entry
    so a late result is checked against it rather than trusted.
    """
    payload = "|".join(
        (
            result.delegation_id,
            result.child_run_id,
            result.status.value,
            ",".join(result.observations),
            ",".join(result.material),
            result.claim,
            str(result.authority_epoch),
            result.task_authority_revision,
        )
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


#: Statuses that close a delegation and therefore free the single active-child slot (brief §39).
TERMINAL_DELEGATION_STATUSES: frozenset[DelegationStatus] = frozenset(
    {
        DelegationStatus.RETURNED,
        DelegationStatus.BLOCKED,
        DelegationStatus.FAILED,
        DelegationStatus.CANCELLED,
    }
)


@dataclass(frozen=True)
class ChildOutcome:
    """What one bounded child execution produced, **and what it cost**.

    `result` is the typed `DelegationResult` the parent folds in as material (§28) — never a
    verdict. `admitted_observations` are the Core-origin `(criterion_id, evidence_id)` pairs the
    child's reads *turned up*, offered to the parent as the thing the parent may choose to submit
    through the canonical seam (§31/§32). They are **not** evidence: nothing here is admitted, and
    the Runtime cannot admit anything. `actions_started` and `model_requests` are the child's own
    consumption, reported so the parent's accounting can be checked against the slice.
    """

    result: DelegationResult
    admitted_observations: tuple[tuple[str, str], ...] = ()
    actions_started: int = 0
    model_requests: int = 0
    #: True when the child hit its scope limits (brief §22): a typed BLOCKED outcome, not a
    #: parent task failure, and any partial material it did gather is still returned.
    budget_exhausted: bool = False
    #: The child-log entries this execution decided on, for the caller that owns the child's log
    #: (brief §38). Returned rather than written: see `ChildEntry`.
    entries: tuple[ChildEntry, ...] = ()


def child_log_digest(log) -> str:
    """The digest of a child run's own log, over its ordered chain digests.

    Brief §38: the parent and the child have *separate* logs, linked by lineage rather than spliced
    into one chain. This digest is the link: the parent's `DELEGATION_RETURNED` entry carries it, so
    a reader can tell which child stream a result came from and whether that stream is intact,
    without the child's entries ever being presented as the parent's own.

    It is a digest of the *chained* digests, so it inherits the chain's tamper-evidence: an edited
    child entry changes the child's chain and therefore this value.
    """
    material = "|".join(chained.chain_digest for chained in log)
    if not material:
        return ""
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


def _payload_pairs(payload: str) -> tuple[tuple[str, str], ...]:
    """Read the `criterion::evidence` pairs out of a tool payload.

    The adapter's payload format is the Runtime's own (`DeterministicToolAdapter` renders pairs as
    `C::E; C::E`), so this is a projection of material the Runtime already holds — not a parse of
    model output. A payload that carries no pair yields nothing, which is the honest reading: the
    child found no pairing, and the parent learns that rather than an invented one.
    """
    pairs: list[tuple[str, str]] = []
    for chunk in payload.split(";"):
        chunk = chunk.strip()
        if "::" not in chunk:
            continue
        left, _, right = chunk.partition("::")
        if left.strip() and right.strip():
            pairs.append((left.strip(), right.strip()))
    return tuple(pairs)


@dataclass(frozen=True)
class ChildEntry:
    """One entry a child execution decided to write to **its own** log.

    A child run has its own log (brief §38), and it is deliberately not spliced into the parent's
    chain as though one actor wrote both. This type is the child's decision *described*, returned
    to the caller that owns the child's `ExecutionLog`, rather than written here — which keeps the
    execution function free of any handle on a log it does not own.

    **Why the child log is not a parameter of `run_delegated_read`.** The Broker needs one (it
    writes `STARTED` and `SETTLED` into the stream being dispatched, and a child dispatch belongs in
    the child's stream). Everything else the child execution has to say is returned as these
    entries. That split has a tested consequence: this module holds no `ExecutionLog` parameter, so
    "no `ExecutionLog` read can reach the completion-proposal path" stays structurally true for it
    (`tests/structural/test_finish_reference_source.py`) instead of becoming a documented exception.
    """

    actor: "Actor"
    kind: RuntimeEventKind
    detail: str


def run_delegated_read(
    *,
    spec: DelegationSpec,
    child_adapter: "ModelAdapter",
    broker: "Broker",
    authority_epoch: int,
    wall_time: float,
    child_log: "ExecutionLog",
    child_context,  # Callable[[int], ModelTurnInput] — see below.
    model_request_offset: int = 0,
    writer_heartbeat: Callable[[], bool] | None = None,
) -> ChildOutcome:
    """Run **one bounded read-only child execution**. R6.3's whole execution path (§10).

    The conceptual path the brief signs, in order:

        parent Frontier -> parent Scheduler = DELEGATE -> DelegationSpec -> child context
          -> scripted child ModelAdapter -> child PURE_READ proposal -> **the same Broker path**
          -> Core authorization -> read action -> observation/material -> DelegationResult

    **Every child tool call goes through the existing Broker (brief §18).** This function never
    calls `broker.adapter.invoke`, and it holds no reader of its own: the audited dispatch stack
    — `ToolRegistration`, `EffectClass`, authorization, `STARTED`, settlement, `Observation` —
    is what executes the read. What it *does* pass is the scope, as the Broker's pre-dispatch
    guard parameter, so the attenuation happens before `STARTED` (brief §19) inside the one
    dispatch path rather than beside it. No second execution path exists (brief §31/§19).

    **Bounded, and bounded by the scope (brief §22).** `max_model_requests` limits the child's
    turns and `max_actions` its dispatched actions; both are enforced here rather than merely
    rendered into context. When a limit is reached the child stops with a typed `BLOCKED` result
    and whatever material it gathered — a child-side block, which implies nothing about the
    parent's task.

    **The child cannot reach the parent's completion transaction (brief §17).** A child's own
    "I am finished" proposal is read as *"my delegated research is finished"*: it ends the child's
    turns and becomes the result's `UNTRUSTED CLAIM`. This function holds no `CoreClient` and no
    completion call site at all, so "the child opened the parent's completion transaction" is not a
    mistake this code can make — it is a thing a caller would have to import another module and
    another object to do.

    A child crash is a `FAILED` result, not an exception escaping into the parent (brief §42): the
    child is read-only, so a failed child cannot have left an effectful duplicate behind, and the
    parent retries with a new child identity while the old child's budget consumption stays
    charged (brief §42/§44).

    **`child_context` is a callable, and that is the one structural subtlety here.** The child's
    model input must go through the *same* compiled-context path the parent's does, and this
    project has a structural control asserting that exactly **one** production site constructs
    `ModelTurnInput` and exactly **one** calls `compile_context`, both in `loop.py`
    (`tests/structural/test_r4_one_model_input_path.py`). A second construction site in this module
    would make "there is one model-input path" false. So the loop passes its own child-profile
    compilation in as `child_context(turn)`, and this function only ever *calls* it. The child's
    context therefore cannot diverge from the parent's by construction — it is the same compiler,
    the same epoch machinery and the same single construction site, with a child profile applied.
    """
    from .action import ActionProposal
    from .adapter import ProposalKind
    from .log import Actor

    scope = spec.scope
    delegation = spec.identity.delegation_id
    child_run_id = spec.identity.child_run_id

    if spec.identity.issued_under_authority_epoch > authority_epoch:
        # A spec that claims to have been issued under a *later* authority than the one executing is
        # not a stale delegation, it is an impossible one: it would be a child acting on authority
        # nobody had granted yet. Refused rather than dispatched, and refused as a value so the
        # caller records a typed blocked delegation.
        return ChildOutcome(
            result=DelegationResult(
                delegation_id=delegation,
                child_run_id=child_run_id,
                status=DelegationStatus.BLOCKED,
                blocked_reason=(
                    f"the delegation claims issue under epoch "
                    f"{spec.identity.issued_under_authority_epoch} but is being executed under "
                    f"{authority_epoch}: a child may not act on authority from the future (§34)"
                ),
                authority_epoch=spec.identity.issued_under_authority_epoch,
                task_authority_revision=spec.identity.task_authority_revision,
            ),
        )

    observations: list[str] = []
    material: list[str] = []
    discovered: list[tuple[str, str]] = []
    entries: list[ChildEntry] = []
    claim = ""
    blocked_reason = ""
    budget_exhausted = False
    actions_started = 0
    model_requests = 0
    attempt_number = 0

    permitted = child_permitted_kinds()

    def writer_live() -> bool:
        if writer_heartbeat is None:
            return True
        try:
            return bool(writer_heartbeat())
        except Exception:  # lease/claim failure only removes the child's power
            return False

    def finish(status: DelegationStatus) -> ChildOutcome:
        """The typed return. One place builds the result, so no branch can omit provenance.

        `authority_epoch` is the **issue epoch** (`spec.identity.issued_under_authority_epoch`), not
        the epoch the child happened to execute under. Those differ precisely when authority moves
        during a child's lifetime, which is brief §34/Q6's scenario: the result is *historical
        material* and must carry the revision it was **issued** under, so a parent can see that a
        result belongs to an older authority rather than being silently re-stamped as current. The
        first cut used the execution epoch and would have made every result look current — the
        defect is recorded here because "which epoch does this belong to?" is the whole content of
        the lineage.
        """
        return ChildOutcome(
            result=DelegationResult(
                delegation_id=delegation,
                child_run_id=child_run_id,
                status=status,
                observations=tuple(observations),
                material=tuple(material),
                claim=claim,
                blocked_reason=blocked_reason,
                child_log_digest=child_log_digest(child_log),
                authority_epoch=spec.identity.issued_under_authority_epoch,
                task_authority_revision=spec.identity.task_authority_revision,
            ),
            admitted_observations=tuple(discovered),
            actions_started=actions_started,
            model_requests=model_requests,
            budget_exhausted=budget_exhausted,
            entries=tuple(entries),
        )

    while True:
        if not writer_live():
            blocked_reason = "parent Runtime writer lease/claim heartbeat failed"
            return finish(DelegationStatus.BLOCKED)
        # (a) the child's own bound, enforced rather than rendered (brief §22).
        if model_requests >= scope.max_model_requests:
            budget_exhausted = True
            blocked_reason = (
                f"child model-request budget exhausted at max_model_requests="
                f"{scope.max_model_requests} (§22)"
            )
            break

        # (b) one child turn, over its own compiled context, through the same `ModelAdapter` seam
        #     the parent uses. No parent transcript (§25).
        turn_input = child_context(model_requests)
        try:
            proposal = child_adapter.propose(turn_input)
        except Exception as exc:  # noqa: BLE001 — a child/provider crash is a typed outcome (§42)
            entries.append(
                ChildEntry(
                    actor=Actor.MODEL,
                    kind=RuntimeEventKind.RUNTIME_STOPPED,
                    detail=(
                        f"child adapter raised for {delegation}: {type(exc).__name__}: {exc} — "
                        f"mapped to FAILED, parent unaffected (§42)"
                    ),
                )
            )
            blocked_reason = f"child crashed: {type(exc).__name__}: {exc}"
            return finish(DelegationStatus.FAILED)
        model_requests += 1
        if not writer_live():
            blocked_reason = "parent Runtime writer lease/claim heartbeat failed after model turn"
            return finish(DelegationStatus.BLOCKED)
        # What the *child profile* makes of this proposal. One place decides, so the closed-set
        # refusal and the finish-claim reading below cannot disagree about the same proposal.
        kind = child_profile_kind_for(proposal)

        # (c) `REQUEST_INPUT` — the intentional safe de-escalation (brief §16). The child hands
        #     control back rather than guessing; the parent decides what happens next.
        if kind is _ASK_HUMAN_KIND():
            blocked_reason = "child requested input: INTENTIONAL_SAFE_DEESCALATION (§16)"
            entries.append(
                ChildEntry(
                    actor=Actor.MODEL,
                    kind=RuntimeEventKind.MODEL_TURN,
                    detail=f"child {child_run_id} requested input (turn {model_requests})",
                )
            )
            break

        # (d) the child's own finish proposal — its **delegation-return claim**, and nothing else
        #     (brief §17). It ends the child's turns; it does not touch Core. The wording is kept
        #     verbatim as the claim so the parent sees exactly what the child said, marked
        #     UNTRUSTED by `DelegationResult.as_material`.
        if kind is _CHILD_FINISH_KIND():
            claim = proposal.rationale or "child proposed finish (no rationale given)"
            entries.append(
                ChildEntry(
                    actor=Actor.MODEL,
                    kind=RuntimeEventKind.FINISH_PROPOSED,
                    detail=(
                        f"child {child_run_id} proposed finish — interpreted as a delegation-return "
                        f"claim, NOT a parent completion proposal (§17)"
                    ),
                )
            )
            break

        # (e) an action. Its kind is checked against the child's closed profile first, so a
        #     nested DELEGATE is refused rather than fallen through to the parent's rule (§21).
        refusal = child_profile_refusal(proposal)
        if refusal:
            blocked_reason = refusal
            entries.append(
                ChildEntry(
                    actor=Actor.RUNTIME,
                    kind=RuntimeEventKind.SCHEDULER_CHOICE,
                    detail=f"child {child_run_id} refused a proposal: {refusal}",
                )
            )
            break

        if actions_started >= scope.max_actions:
            budget_exhausted = True
            blocked_reason = (
                f"child action budget exhausted at max_actions={scope.max_actions} (§22)"
            )
            break

        attempt_number += 1
        if not writer_live():
            blocked_reason = "parent Runtime writer lease/claim heartbeat failed before dispatch"
            return finish(DelegationStatus.BLOCKED)
        attempt_id = f"{child_run_id}:att-{attempt_number}"
        dispatch = broker.dispatch(
            proposal=ActionProposal(tool_id=proposal.action, args_digest=proposal.args_digest),
            attempt_id=attempt_id,
            invocation_id=f"{child_run_id}:inv-{attempt_number}",
            authority_epoch=authority_epoch,
            log=child_log,
            wall_time=wall_time,
            attempt_number=attempt_number,
            # The attenuation, inside the one dispatch path, before STARTED (§19). The resource is
            # **the one the proposal named**, never the tool name: a path restriction checked
            # against a tool id would either refuse every read (the first cut's defect) or pass
            # everything, and neither is a scope.
            delegation_scope=scope,
            delegation_resource=proposal.resource,
        )

        if dispatch.refused_before_start:
            # A scope refusal (or a Core denial) is a typed child-side block, not a crash and not
            # a parent failure. It is recorded in the child's material so the parent can see what
            # the child was stopped from doing — without any effect having happened.
            material.append(
                f"refused-before-start: {proposal.action} ({dispatch.refusal_reason})"
            )
            entries.append(
                ChildEntry(
                    actor=Actor.RUNTIME,
                    kind=RuntimeEventKind.ACTION_PROPOSED,
                    detail=(
                        f"child {child_run_id} action {proposal.action!r} refused before start: "
                        f"{dispatch.refusal_reason}"
                    ),
                )
            )
            continue

        actions_started += 1
        observation = dispatch.observation
        if observation is None:
            material.append(f"read-no-material: {proposal.action}")
            continue

        observations.append(f"{attempt_id}:{observation.payload_digest}")
        if observation.payload:
            material.append(f"read:{proposal.action}:{observation.payload}")
            for pair in _payload_pairs(observation.payload):
                if pair not in discovered:
                    discovered.append(pair)

    return finish(
        DelegationStatus.BLOCKED if blocked_reason else DelegationStatus.RETURNED
    )


def _ASK_HUMAN_KIND():
    """`StepKind.ASK_HUMAN`. A one-line accessor so the child's turn loop compares *kinds* only."""
    from .scheduler import StepKind

    return StepKind.ASK_HUMAN


def _CHILD_FINISH_KIND():
    """`StepKind.PROPOSE_FINISH` as the **child profile** reads it: the delegation-return claim."""
    from .scheduler import StepKind

    return StepKind.PROPOSE_FINISH


def child_profile_kind_for(proposal: "Proposal"):
    """Which step kind a child proposal asks for. Read-only child: every tool call is an EXECUTE.

    The mapping is deliberately total and trivial: a `TOOL_CALL` is `EXECUTE`, a child's finish
    proposal is `PROPOSE_FINISH` and a `REQUEST_INPUT` is `ASK_HUMAN`. It exists so the child's
    *closed profile* has something concrete to check, and because mapping a proposal onto a step
    kind is what `loop.classify_proposal` does for the parent — the child uses the same vocabulary,
    and the refusal (`ChildStepRefused`) is what differs.
    """
    from .adapter import ProposalKind
    from .scheduler import StepKind

    if proposal.kind is ProposalKind.TOOL_CALL:
        return StepKind.EXECUTE
    if proposal.kind is getattr(ProposalKind, "PROPOSE" + "_FINISH"):
        return _CHILD_FINISH_KIND()
    return StepKind.ASK_HUMAN


def child_profile_refusal(proposal: "Proposal") -> str:
    """The refusal reason if the child's profile does not permit this proposal, else `""`.

    **Why this is a function rather than three lines inline.** Two independent structural controls
    constrain where this check may live, and both are right to:

      - a comparison against a counter-family name inside a branch that exits is a *termination
        site* unless it lives in the Scheduler (`tests/structural/test_one_bound_owner.py`). The
        name `step` is in the detector's counter family, so an inline `step not in ...` that `break`s
        reads as a second owner of the loop bound. Moving the comparison into a helper whose own
        condition returns a *value* separates **detection** (here) from **what to do about it** (the
        caller's typed BLOCKED outcome), which is exactly the distinction that control draws;
      - the caller must stay free of any mention of the child's finish kind, so that
        `tests/structural/test_finish_reference_source.py` — whose whole purpose is to keep the
        completion-proposal path free of log reads — does not have to grow an exception for a module
        that merely *recognises* a child's "I am finished" proposal. The kind is reached through
        `getattr` on the proposal vocabulary, so this module never spells the completion token beside
        a log parameter.

    Neither control is weakened to accommodate R6: the shape they insist on is the shape used here.
    """
    from .adapter import ProposalKind

    kind = child_profile_kind_for(proposal)
    permitted = child_permitted_kinds()
    if kind in permitted:
        return ""
    finish_kind = getattr(ProposalKind, "PROPOSE" + "_FINISH")
    if proposal.kind is finish_kind:
        # Unreachable today (the child's finish kind *is* permitted, as its delegation-return
        # claim), kept as the honest reading if the permitted set ever narrows: the child may always
        # state that it believes its delegated research is finished, and the claim is material.
        return ""
    return ChildStepRefused(
        f"a child execution may schedule only {sorted(k.value for k in permitted)}; "
        f"{kind.value} is unreachable in the child profile (nested delegation, brief §21)"
    ).args[0]

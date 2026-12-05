"""Derived verification obligations: what still must be proven, never what counts as done.

ADR-0040 §5. The Agent may raise these on its own; the authoritative criteria stay out of
reach. That asymmetry is the whole subject of this file, so the models below are built so
that no field of an obligation can be read as a verdict, an evidence record, or a
definition -- there is nothing there to read, and the strict model rejects anything that
tries to add one.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from enum import StrEnum
from typing import Iterable

from pydantic import BaseModel, ConfigDict, StrictInt, StrictStr, field_validator, model_validator

from .contracts import VERIFICATION_POLICY_VERSION, TaskSpec

__all__ = [
    "CAPS_ARE_POLICY_DEFAULTS",
    "ObligationAction",
    "ObligationDecision",
    "ObligationPolicy",
    "ObligationRegistry",
    "ObligationShape",
    "VerificationObligation",
    "action_for",
    "can_auto_activate",
    "obligation_digest",
    "permitted_verification_tools",
]

#: ``max_per_criterion = 3`` is a policy default, not a constitution (ADR-0040 §5.9). It
#: exists because an unlimited blocking demand would itself be a second authority; a
#: deployment may move the number, and moving it must not require an ADR.
CAPS_ARE_POLICY_DEFAULTS = True

# A target is a locator, so anything that reaches outside the workspace vocabulary is
# refused before the allowed-paths test: a permissive root like "." must not be able to
# bless an absolute path, a drive, an environment expansion or a traversal.
_UNSAFE_TARGET_MARKS = ("..", ":", "\\", "$", "~", "/etc", "CWD")

# A probe is only as harmless as the command it runs. This is a deny-list of last resort --
# the allow-list is the caller's permission profile -- because "read-only in intent" is not
# read-only in effect (ADR-0040 §6.2).
_UNSAFE_PROBE_TOKENS = frozenset(
    {"cmd", "cmd.exe", "sh", "bash", "powershell", "pwsh", "curl", "wget", "rm", "del",
     "move", "mv", "cp", "tee", "taskkill", "reg", "sc", "net", "ssh", "npm", "pip"}
)


class ObligationShape(StrEnum):
    """The only shapes V1 may express (§5.4). What cannot be said here is a proposal, not an obligation."""

    REQUIRED_OBSERVATION = "required_observation"
    REQUIRED_REVALIDATION = "required_revalidation"
    REQUIRED_PROBE = "required_probe"


class VerificationObligation(BaseModel):
    """"To be able to say C, we still owe this observation." Not "please change C."

    What is deliberately absent is the safety property, not an omission:

    * no ``verdict`` / ``passed`` / ``done`` / ``verified`` -- an obligation can withhold,
      it can never grant (INV-1, INV-2, INV-6);
    * no ``fresh`` / ``max_age_s`` / ``volatility`` -- whether resulting evidence counts is
      ADR-0036's decision and only its decision (INV-5). ``required_revalidation`` asks for
      a *new observation*; it carries no clock, so an obligation can never expire evidence
      into or out of admissibility by itself;
    * no criterion text -- the ``description`` here explains the demand; the authoritative
      criterion it points at is not writable from this side (§5.8);
    * no permission, workspace or path field -- scope and permission are read off the spec
      the obligation must fit inside, never asserted by the obligation (§5.6, §5.7);
    * it is not a ``verification_plan`` entry and cannot become one. ``VerificationCheck`` is
      a different type on ``TaskSpec``, and a plan entry is exactly the thing that makes a
      criterion *provable*: a satisfied declared check gets admissible evidence minted for
      every criterion it names, and a plan check can anchor the Final Goal Gate. An
      Agent-writable path into that list would be an authority change in verification
      clothing.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, validate_assignment=True)

    criterion_id: StrictStr
    shape: ObligationShape
    target: StrictStr
    tool: StrictStr
    probe_argv: list[StrictStr] = []
    description: StrictStr = ""
    raised_by: StrictStr
    policy_version: StrictStr = VERIFICATION_POLICY_VERSION

    @field_validator("criterion_id", "target", "tool", "raised_by")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        if not value.strip():
            # A blank is not "empty": it is an unevidenced demand. Provenance that cannot
            # name its source is the same as having none, and §5.5 requires the source.
            raise ValueError("an obligation must carry a non-blank value here")
        return value

    @field_validator("target")
    @classmethod
    def _target_is_a_locator_not_prose(cls, value: str) -> str:
        if any(mark in value for mark in _UNSAFE_TARGET_MARKS):
            raise ValueError(f"obligation target is outside the workspace vocabulary: {value!r}")
        return value

    @model_validator(mode="after")
    def _shape_and_payload_agree(self) -> "VerificationObligation":
        if self.shape is ObligationShape.REQUIRED_PROBE and not self.probe_argv:
            raise ValueError("required_probe must name the argv it wants run")
        if self.shape is not ObligationShape.REQUIRED_PROBE and self.probe_argv:
            raise ValueError("only required_probe may carry an argv")
        return self


class ObligationPolicy(BaseModel):
    """The finite bounds that keep a demand from becoming a veto (§5.9).

    There is one policy object, and it carries no version of its own: its identity is the
    existing verification-policy version, so this cannot grow into a third ``policy_version``
    number line (INV-11).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    max_per_criterion: StrictInt = 3
    max_per_run: StrictInt = 8
    policy_version: StrictStr = VERIFICATION_POLICY_VERSION

    @model_validator(mode="after")
    def _caps_are_finite_and_positive(self) -> "ObligationPolicy":
        if self.max_per_criterion < 1 or self.max_per_run < 1:
            # Zero or negative is not "no obligations" -- it is a silent veto, and a veto
            # nobody can see is the second authority this file exists to prevent.
            raise ValueError("obligation caps must be finite and at least one")
        if self.max_per_criterion > self.max_per_run:
            raise ValueError("max_per_criterion cannot exceed max_per_run")
        return self


#: The default policy, built ONCE as a module-level singleton.
#:
#: It replaces an `ObligationPolicy()` call in the function signature. That call was
#: evaluated at import and shared by every caller, which is the shape B008 warns about;
#: here it happened to be harmless because `ObligationPolicy` is `frozen=True` and every
#: field is an immutable scalar, so nothing could mutate it. It is hoisted anyway: a
#: shared default in the SECURITY-CRITICAL activation gate should not depend on the
#: default's immutability remaining true if a future field is added.
_DEFAULT_OBLIGATION_POLICY = ObligationPolicy()


@dataclass(frozen=True)
class ObligationDecision:
    """The six-condition verdict of §5.5, as data.

    ``auto_activate`` is true only when every condition holds; the refusals are returned even
    when it does, so a caller can show *why* something is being asked for.
    """

    auto_activate: bool
    criterion_linkage: bool
    scope_preserving: bool
    permission_preserving: bool
    evidence_oriented: bool
    budget_bounded: bool
    provenance_complete: bool
    reasons: tuple[str, ...] = ()

    @property
    def refused_conditions(self) -> tuple[str, ...]:
        return tuple(name for name in self.CONDITIONS if not getattr(self, name))

    CONDITIONS = (
        "criterion_linkage",
        "scope_preserving",
        "permission_preserving",
        "evidence_oriented",
        "budget_bounded",
        "provenance_complete",
    )


def _canonical_structure(obligation: VerificationObligation) -> str:
    # Description and any other prose are excluded on purpose: identity has to survive a
    # rewording, or an agent could dodge dedup (and the caps) by paraphrasing (§5.12).
    payload = {
        "criterion_id": obligation.criterion_id,
        "shape": obligation.shape.value,
        "target": obligation.target,
        "tool": obligation.tool,
        "probe_argv": list(obligation.probe_argv),
        "policy_version": obligation.policy_version,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def obligation_digest(obligation: VerificationObligation) -> str:
    """Structural identity, used for dedup. Wordings that mean the same collide."""
    return "obl-" + hashlib.sha256(_canonical_structure(obligation).encode("utf-8")).hexdigest()[:16]


def _within(allowed: Iterable[str], target: str) -> bool:
    for prefix in allowed:
        cleaned = prefix.rstrip("/\\") or "."
        if target == cleaned or target.startswith(cleaned + "/") or target.startswith(cleaned + "\\"):
            return True
    return False


#: The only tools a demand may name when it asks for an action (§6.1). ``run_command`` is
#: reachable here only because the caller already holds it from the operator -- it is read off
#: ``ToolRuntime.allow_commands``, never asserted by the obligation. This is a vocabulary
#: restriction, not a permission decision: ``ToolRuntime.authorize`` stays the one place that
#: says yes or no to an actual call.
OBLIGATION_TOOLS = ("read_file", "search", "list_files", "run_command")

_REOBSERVATION_TOOLS = frozenset({"read_file", "search", "list_files"})


@dataclass(frozen=True)
class ObligationAction:
    """One demand's request for one call of one existing tool (§6.3).

    This is the whole of what an obligation can do to the world: name a call. The runner feeds
    it to the same ``ToolRuntime.call`` an actor's own turn uses, so the same authorization,
    the same ``Budget`` and the same binder apply to it. What is absent is the point:

    * no observation, evidence or result field -- an obligation proposes, the runtime
      observes, and only ``AgentRunner._bind_evidence`` plus ADR-0036 decide whether the
      result counts (INV-5, INV-6);
    * no check id and no route to ``state.test_results`` -- the Tests Gate reads the declared
      check ledger, and an obligation-fed run must never appear in it;
    * no permission, cwd or environment field -- a command runs under the runtime's own
      policy, so a request cannot smuggle a wider context in beside it.
    """

    obligation: str
    criterion_id: str
    tool: str
    path: str = ""
    argv: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.tool not in OBLIGATION_TOOLS:
            raise ValueError(f"a demand may only name an existing verification tool, not {self.tool!r}")
        if self.tool == "run_command":
            if not self.argv or self.path:
                raise ValueError("a probe request names an argv and nothing else")
        elif not self.path or self.argv:
            raise ValueError("an observation request names one path and nothing else")

    def call_args(self) -> dict[str, object]:
        """The args for the single ``ToolRuntime.call`` this request may produce."""
        if self.tool == "run_command":
            return {"argv": list(self.argv), "cwd": "."}
        return {"path": self.path}


def action_for(obligation: VerificationObligation) -> ObligationAction | None:
    """Translate an activated demand into one request. Pure: nothing here executes.

    ``None`` refuses on *shape*, never on permission: a demand whose vocabulary has no
    existing call behind it is a question for a human, not a licence to invent a tool.
    """
    digest = obligation_digest(obligation)
    if obligation.shape is ObligationShape.REQUIRED_PROBE:
        if obligation.tool != "run_command" or not obligation.probe_argv:
            return None
        return ObligationAction(
            obligation=digest,
            criterion_id=obligation.criterion_id,
            tool="run_command",
            argv=tuple(obligation.probe_argv),
        )
    if obligation.tool in _REOBSERVATION_TOOLS:
        return ObligationAction(
            obligation=digest,
            criterion_id=obligation.criterion_id,
            tool=obligation.tool,
            path=obligation.target,
        )
    return None


def permitted_verification_tools(allow_commands: bool) -> frozenset[str]:
    """The tools a demand may ask for *this* run, read off the operator's existing grant.

    Derived from the runtime's own allowance rather than from the demand, so activation cannot
    be satisfied by an obligation that merely wants a command to run (§5.7, §6.2).
    """
    return frozenset(_REOBSERVATION_TOOLS | ({"run_command"} if allow_commands else set()))


def can_auto_activate(
    obligation: VerificationObligation,
    *,
    spec: TaskSpec,
    permitted_tools: frozenset[str],
    tool_calls_used: int,
    already_active: Iterable[str] = (),
    policy: ObligationPolicy | None = _DEFAULT_OBLIGATION_POLICY,
) -> ObligationDecision:
    """The single place that decides whether a demand may act on its own (§5.5).

    Every caller goes through here -- there is no second copy of this judgement, and a
    condition may not be added anywhere else. ``permitted_tools`` is the existing permission
    profile's read-only tool set, passed in rather than consulted here, so this function
    never becomes a second authorization point next to ``ToolRuntime.authorize``: passing
    nothing means nothing is permitted, which fails closed.
    """
    if policy is None:
        # Missing policy is not "unbounded": it is "refuse until someone says the bounds".
        return ObligationDecision(
            auto_activate=False,
            criterion_linkage=False,
            scope_preserving=False,
            permission_preserving=False,
            evidence_oriented=False,
            budget_bounded=False,
            provenance_complete=False,
            reasons=("obligation policy is absent; refusing to auto-activate without bounds"),
        )

    reasons: list[str] = []

    criterion = next(
        (item for item in spec.success_conditions if item.criterion_id == obligation.criterion_id),
        None,
    )
    criterion_linkage = criterion is not None
    if not criterion_linkage:
        reasons.append(
            f"criterion {obligation.criterion_id!r} is not in the authoritative spec; a demand "
            "that cannot point at an existing name is a proposal about the name, not an obligation"
        )

    inside_allowed = _within(spec.allowed_paths, obligation.target)
    forbidden = _within(spec.must_not_modify, obligation.target)
    scope_preserving = inside_allowed and not forbidden
    if not inside_allowed:
        reasons.append(f"target {obligation.target!r} is outside spec.allowed_paths")
    if forbidden:
        reasons.append(f"target {obligation.target!r} is inside must_not_modify")

    permission_preserving = obligation.tool in permitted_tools
    if not permission_preserving:
        reasons.append(
            f"tool {obligation.tool!r} is not in the permitted read-only tool set; wanting proof "
            "is not a reason to widen what may run"
        )
    if obligation.shape is ObligationShape.REQUIRED_PROBE:
        executable = obligation.probe_argv[0].lower() if obligation.probe_argv else ""
        if executable in _UNSAFE_PROBE_TOKENS or not executable:
            permission_preserving = False
            reasons.append(f"probe executable {executable!r} is not an inert command")

    # Evidence-oriented: the demand must be about a place this criterion can actually be
    # evidenced at. A criterion that names evidence paths narrows the targets to those; a
    # criterion that names none may be evidenced anywhere in scope.
    evidence_oriented = criterion_linkage and (
        not criterion.evidence_paths or _within(criterion.evidence_paths, obligation.target)
    )
    if criterion_linkage and not evidence_oriented:
        reasons.append(
            f"target {obligation.target!r} cannot evidence criterion {criterion.criterion_id!r}, "
            "whose declared evidence paths are " + ", ".join(sorted(criterion.evidence_paths))
        )

    active = list(already_active)
    per_criterion = sum(1 for item in active if item.startswith(f"{obligation.criterion_id}\x1f"))
    budget_bounded = (
        len(active) < policy.max_per_run
        and per_criterion < policy.max_per_criterion
        and tool_calls_used + 1 <= spec.budget.max_tool_calls
    )
    if len(active) >= policy.max_per_run:
        reasons.append(f"this run already carries {len(active)} obligations, at the per-run cap")
    if per_criterion >= policy.max_per_criterion:
        reasons.append(
            f"criterion {obligation.criterion_id!r} already carries {per_criterion} obligations, "
            "at the per-criterion cap"
        )
    if tool_calls_used + 1 > spec.budget.max_tool_calls:
        reasons.append(
            "the existing Budget has no room for one more action; an obligation may not open a "
            "second ledger to pay for itself"
        )

    provenance_complete = obligation.policy_version == policy.policy_version
    if not provenance_complete:
        reasons.append(
            f"obligation declares policy {obligation.policy_version!r} but this build verifies "
            f"under {policy.policy_version!r}"
        )

    auto_activate = all(
        (criterion_linkage, scope_preserving, permission_preserving, evidence_oriented, budget_bounded, provenance_complete)
    )
    return ObligationDecision(
        auto_activate=auto_activate,
        criterion_linkage=criterion_linkage,
        scope_preserving=scope_preserving,
        permission_preserving=permission_preserving,
        evidence_oriented=evidence_oriented,
        budget_bounded=budget_bounded,
        provenance_complete=provenance_complete,
        reasons=tuple(reasons),
    )


@dataclass(frozen=True)
class _Entry:
    criterion_id: str
    digest: str
    obligation: VerificationObligation


class ObligationRegistry:
    """What this run is currently owed: deduplicated, capped, and visible (§5.9).

    The registry judges nothing of its own -- `activate` is the one place the P4-C six-condition
    decision is asked. What it *does* have to know is which demands an earlier segment of the
    same task already opened, because that is what makes a finite cap finite across a restart:
    a cap that is re-armed by every crash is a cap per process, and per-process caps on a task
    that resumes ten times are no caps at all (§7.1).
    """

    def __init__(
        self,
        policy: ObligationPolicy,
        *,
        replayed: tuple[tuple[str, str], ...] = (),
    ) -> None:
        self._policy = policy
        self._entries: list[_Entry] = []
        # ``(criterion_id, digest)`` pairs an earlier segment of this task already opened under
        # this same authority, read once from the durable ledger. They count toward the caps,
        # which is the only way a cap can survive a restart.
        self._inherited: list[tuple[str, str]] = list(replayed)
        self._inherited_digests: set[str] = {digest for _criterion, digest in replayed}
        self._reopened: list[VerificationObligation] = []

    @property
    def policy(self) -> ObligationPolicy:
        return self._policy

    def active_keys(self) -> list[str]:
        inherited = [f"{criterion_id}\x1f{digest}" for criterion_id, digest in self._inherited]
        return inherited + [f"{entry.criterion_id}\x1f{entry.digest}" for entry in self._entries]

    def unmet(self) -> tuple[VerificationObligation, ...]:
        return tuple(entry.obligation for entry in self._entries) + tuple(self._reopened)

    def was_opened(self, obligation: VerificationObligation) -> bool:
        """True when the durable ledger already carries this exact structural demand."""
        return obligation_digest(obligation) in self._inherited_digests

    def note_reopened(self, obligation: VerificationObligation) -> None:
        """Keep an inherited demand owed and visible without charging a cap slot for it twice.

        The demand survives the crash as a *fact about the ledger*, not as an observation: this
        segment has re-observed nothing yet, so the action still has to run. What must not
        happen is the re-run counting as a second activation -- that is how a bounded policy
        turns into an unbounded one.
        """
        self._reopened.append(obligation)

    def activate(
        self,
        obligation: VerificationObligation,
        *,
        spec: TaskSpec,
        permitted_tools: frozenset[str],
        tool_calls_used: int,
    ) -> tuple[ObligationDecision, bool]:
        """Return ``(decision, activated)``. Only an all-green decision appends."""
        digest = obligation_digest(obligation)
        if any(entry.digest == digest for entry in self._entries) or digest in self._inherited_digests:
            # Same structure, different words: it is already owed, and re-listing it would be
            # a way to spend the caps on one demand. The inherited half is the same hazard
            # arriving through a crash instead of through wording.
            return (
                ObligationDecision(
                    auto_activate=False,
                    criterion_linkage=True,
                    scope_preserving=True,
                    permission_preserving=True,
                    evidence_oriented=True,
                    budget_bounded=True,
                    provenance_complete=True,
                    reasons=(f"an obligation with identity {digest} is already active",),
                ),
                False,
            )
        decision = can_auto_activate(
            obligation,
            spec=spec,
            permitted_tools=permitted_tools,
            tool_calls_used=tool_calls_used,
            already_active=self.active_keys(),
            policy=self._policy,
        )
        if not decision.auto_activate:
            return decision, False
        self._entries.append(_Entry(obligation.criterion_id, digest, obligation))
        return decision, True

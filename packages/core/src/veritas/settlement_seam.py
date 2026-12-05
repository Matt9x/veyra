"""The external settlement seam (R9 C2-R2A): one semantic owner for what an executed
effect *means* as a settlement, shared by Core's internal path and the wire.

The gap this closes
-------------------
Core's internal tool execution ends in a settled `ToolSettlement` and a recorded
`Observation` (`runner.py`: intent row -> authorization -> `ToolRuntime.call` ->
`settlement_outcome_for` -> `record_observation`). An external executor that runs an
ALREADY-AUTHORIZED invocation had no route to the same place: `StateStore.record_observation`
is a bare append with no proof of authorization binding, and nothing on the wire could
turn an execution result into an Observation at all. This module is that route -- by
EXTRACTION, not reinvention: the semantics it applies are the ones the internal path
already owns, imported from where they live (`settlement.settlement_outcome_for`,
`settlement.file_locator`, the `ToolSettlement` lifecycle, `StateStore.record_tool_invocation`,
`StateStore.record_observation`).

What this seam is not
---------------------
* It is **not** `record_observation` exposed. The store write happens only after the
  settlement's identity has been validated against what Core itself authorized AND
  durably recorded at authorization time, and the Observation is constructed from facts
  Core verifies against its own workspace -- not from a payload Core is asked to believe.
* It is **not** an evidence path. It mints no `EvidenceRecord`, reads no criterion,
  reaches no verdict, touches no phase. Evidence binding stays with
  `evidence_resolution` at finish time; DONE stays single and Core's.

The authorization memory
------------------------
"Guest cannot settle an invocation Core did not authorize" is enforceable only if Core
REMEMBERS what it authorized. The internal path records exactly this durable memory via
`StateStore.record_tool_invocation` before the effect (runner's intent + authorization
rows). The wire path feeds the same memory through :meth:`EffectSettlement.record_authorized_invocation`;
:setmeth:`EffectSettlement.settle` then refuses any invocation that never went through it,
any settlement whose identity disagrees with the recorded authorization, and any replay
that contradicts the settlement already on file.

Replay / idempotency
--------------------
The durable identity of a settlement is the Observation Core recorded for the invocation.
A replay of the SAME settlement (same invocation, same facts, unchanged world) is
recognized and answered idempotently -- no second Observation row, no second effect. A
conflicting replay (same invocation, different result) or a changed world (the file no
longer hashes to what was settled) fails closed. Nothing here ever re-executes an effect;
settlement reports past execution.
"""

from __future__ import annotations

import hashlib
import posixpath
from pathlib import Path
from typing import Any

from pydantic import ConfigDict, StrictBool, StrictStr, field_validator

from . import permission_profile as core_permission
from .contracts import Observation, ObservationStatus, SideEffectOutcome, StrictModel
from .settlement import (
    SETTLEMENT_OUTCOME_UNKNOWN,
    EffectClass,
    SettlementError,
    SettlementState,
    ToolSettlement,
    file_locator,
    settlement_outcome_for,
)

# ======================================================================================
# Refusal vocabulary (shared verbatim with the ZR-ABI/0.4 wire)
# ======================================================================================

#: No invocation by this id was ever authorized on this run.
SETTLEMENT_UNKNOWN_INVOCATION = "UNKNOWN_INVOCATION"
#: The settlement contradicts what Core authorized for this invocation, or contradicts
#: a settlement already on file (including because the world changed underneath it).
SETTLEMENT_CONFLICT = "SETTLEMENT_CONFLICT"
#: The recorded authorization for this invocation is not an allow.
SETTLEMENT_UNAUTHORIZED = "SETTLEMENT_UNAUTHORIZED"
#: A malformed execution-fact field (non-portable path, unmapped effect class, ...).
SETTLEMENT_UNTYPED_BODY = "UNTYPED_BODY"


class SettlementRefused(Exception):
    """A typed, wire-encodable settlement refusal. `code` is always one of the above."""

    def __init__(self, code: str, detail: str, path: str = "") -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.path = path


#: The effect-class -> capability projection, single-sourced here so the wire's
#: authorize path and this seam's re-evaluation ask the SAME question. `UNKNOWN` is
#: deliberately absent (an undeclared effect has no capability to ask about -- the
#: answer stays Core's, never a guess), exactly as the wire's own table does.
CAPABILITY_BY_EFFECT: dict[str, str] = {
    "PURE_READ": "read",
    "RECONCILABLE_WRITE": "write",
    "IDEMPOTENT_COMMAND": "command",
    "NON_IDEMPOTENT_COMMAND": "command",
}

#: The raw execution outcomes a reporter may state. These are Core's own
#: `ObservationStatus` words: the seam refuses to invent a fourth answer to
#: "what did the effect do".
OUTCOME_SUCCEEDED = "SUCCEEDED"
OUTCOME_FAILED = "FAILED"
OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"
REPORTED_OUTCOMES = (OUTCOME_SUCCEEDED, OUTCOME_FAILED, OUTCOME_UNKNOWN)


def expected_binding_digest(tool: str, args_digest: str) -> str:
    """The binding digest Core validates a settlement against.

    This is the Runtime's own documented binding formula (`ActionIdentity.body_digest`:
    sha256 over ``f"{tool_id}|{args_digest}"``, truncated to 32 hex) -- the exact value
    Core echoes at authorize time. Re-deriving it here lets Core check, independently,
    that the tool/args pair a settlement names is the pair the binding was computed
    over; a tampered binding fails this derivation and is refused.
    """
    return hashlib.sha256(f"{tool}|{args_digest}".encode("utf-8")).hexdigest()[:32]


# ======================================================================================
# Wire-shaped execution facts
# ======================================================================================


class SettledEffect(StrictModel):
    """The execution facts a reporter states about an ALREADY-AUTHORIZED invocation.

    Every field is a raw fact of what execution produced -- identity (bound to the
    recorded authorization) and outcome. The model structurally cannot carry a
    criterion id, a criterion-evidence pairing, an `EvidenceRecord`, a verdict, or any
    phase mutation: those fields do not exist here, and `extra="forbid"` (inherited
    from `StrictModel`) refuses them before any Core mechanism is reached.
    """

    invocation_id: StrictStr
    tool: StrictStr
    effect_class: StrictStr
    args_digest: StrictStr
    binding_digest: StrictStr
    outcome: StrictStr
    #: Workspace-relative paths the effect is reported to have touched. Core verifies
    #: each one against its own workspace and derives the canonical locators itself.
    affected_paths: list[StrictStr] = []
    error_class: StrictStr | None = None

    @field_validator("outcome")
    @classmethod
    def _outcome_is_core_vocabulary(cls, value: str) -> str:
        if value not in REPORTED_OUTCOMES:
            raise ValueError(
                f"outcome {value!r} is not one of the reported execution outcomes "
                f"{list(REPORTED_OUTCOMES)}"
            )
        return value


class SettlementResult(StrictModel):
    """What a settlement returned. A locator here is **descriptive Core output**,
    not Guest authority: evidence binding and verdicts remain Core's alone."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    invocation_id: StrictStr
    settlement_state: StrictStr
    outcome: StrictStr
    locators: list[StrictStr]
    idempotent: StrictBool = False
    decided_under_authority_epoch: int = 0


# ======================================================================================
# The seam
# ======================================================================================


def _portable_relative_path(raw: str) -> str:
    """Normalize one reported path to a clean, workspace-relative POSIX path.

    A settlement names what execution produced, and Core will hash what it names
    against its OWN workspace. Absolute paths, drive letters, backslashes and
    traversal are not portable statements about that workspace; they are refused
    rather than guessed at.
    """
    if not raw or raw.strip() != raw:
        raise SettlementRefused(
            SETTLEMENT_UNTYPED_BODY, f"affected path is empty or unpadded: {raw!r}", path="affected_paths"
        )
    if "\\" in raw or ":" in raw or raw.startswith("/"):
        raise SettlementRefused(
            SETTLEMENT_UNTYPED_BODY,
            f"affected path {raw!r} is not a portable workspace-relative POSIX path",
            path="affected_paths",
        )
    normalized = posixpath.normpath(raw)
    if normalized in (".", "..") or normalized.startswith("../"):
        raise SettlementRefused(
            SETTLEMENT_UNTYPED_BODY,
            f"affected path {raw!r} escapes the workspace",
            path="affected_paths",
        )
    return normalized


class EffectSettlement:
    """The settlement seam for ONE run. Holds Core mechanisms; authors the Observation
    from facts Core verifies; decides nothing about evidence, criteria or phases."""

    def __init__(
        self, *, store: Any, spec: Any, state: Any, workspace_root: Path,
        profile: Any, correlation_id: str = "", postimage=None,
    ) -> None:
        self.store = store
        self.spec = spec
        self.state = state
        self.workspace_root = Path(workspace_root)
        # The operator's permission profile -- the same authority the CLI feeds
        # `ToolRuntime` (`--permission-profile`). Permission is operator-owned, never
        # task-owned: a TaskSpec carries no rules and the seam would not read one.
        self.profile = profile
        self.correlation_id = correlation_id
        self.postimage = postimage

    # -- authorization memory -----------------------------------------------------

    def record_authorized_invocation(
        self, *, invocation_id: str, tool: str, effect_class: str,
        args_digest: str, binding_digest: str, decision: str,
    ) -> None:
        """Durably record a wire authorization, BEFORE any effect can exist for it.

        This is the wire counterpart of the runner's own intent + authorization rows
        (`runner.py`: `record_tool_invocation` before execution, `_record_authorization`
        at the decision): the same `ToolSettlement` lifecycle, the same upsert row, so
        a later settlement can be validated against what Core actually decided. The
        binding digest is checked against Core's own re-derivation at the door -- an
        authorization whose stated binding does not bind the stated body is refused,
        not stored.
        """
        if expected_binding_digest(tool, args_digest) != binding_digest:
            raise SettlementRefused(
                SETTLEMENT_CONFLICT,
                f"binding_digest does not bind this invocation's body "
                f"(tool={tool!r}, args_digest={args_digest!r})",
                path="binding_digest",
            )
        if effect_class not in CAPABILITY_BY_EFFECT:
            raise SettlementRefused(
                SETTLEMENT_UNTYPED_BODY,
                f"effect_class {effect_class!r} has no capability projection",
                path="effect_class",
            )
        settlement = ToolSettlement(
            invocation_id=invocation_id,
            tool=tool,
            effect_class=EffectClass(effect_class),
            args_digest=args_digest,
        )
        # Non-allow decisions move the lifecycle to its terminal DENIED state with the
        # refusal recorded -- the same words the runner records for a refused call.
        settlement.record_authorization(decision)
        self.store.record_tool_invocation(
            self.state.run_id, settlement, correlation_id=self.correlation_id
        )

    # -- settlement ---------------------------------------------------------------

    def settle(self, reported: SettledEffect, *, authority_epoch: int) -> SettlementResult:
        """Settle one reported effect of an already-authorized invocation.

        Order of authority: identity against the durable authorization first, then the
        permission question re-asked from Core's own profile, then the Observation --
        constructed from what Core can verify in its own workspace -- and finally the
        settlement conclusion through the SAME normalization the internal path uses.
        """
        run_id = self.state.run_id
        row = self._authorization_row(run_id, reported.invocation_id)
        self._check_identity(row, reported)
        self._re_evaluate_permission(reported)

        if row["state"] == SettlementState.SETTLED.value:
            return self._replay_verdict(run_id, reported, row, authority_epoch)
        if row["state"] == SettlementState.AWAITING_HUMAN.value:
            raise SettlementRefused(
                SETTLEMENT_CONFLICT,
                f"invocation {reported.invocation_id!r} settled as OUTCOME_UNKNOWN and is "
                "awaiting a human decision; a settlement frame cannot override it",
            )
        if row["state"] not in (SettlementState.INTENT_RECORDED.value, SettlementState.EXECUTING.value):
            raise SettlementRefused(
                SETTLEMENT_UNAUTHORIZED,
                f"invocation {reported.invocation_id!r} was not authorized "
                f"(settlement state {row['state']!r})",
            )

        observation = self._observation_from_reported(reported)
        outcome, outcome_reason = settlement_outcome_for(
            EffectClass(reported.effect_class), observation
        )
        settlement = self._lifecycle_from_row(row)
        try:
            # By the time a settlement arrives, its execution has necessarily started;
            # the lifecycle walks intent -> executing -> settled in one honest motion.
            settlement.record_execution_started()
            settlement.record_settlement(
                outcome,
                reason=outcome_reason,
                evidence={
                    "status": observation.status.value,
                    "error_class": observation.error_class,
                    "side_effect_outcome": observation.side_effect_outcome.value,
                    "origin": "external settlement",
                },
            )
        except SettlementError as exc:
            raise SettlementRefused(
                SETTLEMENT_CONFLICT,
                f"settlement lifecycle refused the transition: {exc}",
            ) from exc
        self.store.record_tool_invocation(
            run_id, settlement, correlation_id=self.correlation_id
        )
        # The Observation is recorded ONLY here -- after every guard above held. This
        # append is the settlement's durable identity; the replay verdict compares
        # against exactly this row.
        self.store.record_observation(run_id, observation)
        return SettlementResult(
            invocation_id=reported.invocation_id,
            settlement_state=settlement.state.value,
            outcome=outcome,
            locators=[
                ref
                for ref in observation.evidence_refs
                if ref.startswith("file:")
            ],
            idempotent=False,
            decided_under_authority_epoch=authority_epoch,
        )

    # -- internals ------------------------------------------------------------------

    def _authorization_row(self, run_id: str, invocation_id: str) -> dict[str, Any]:
        for row in self.store.tool_invocations(run_id):
            if row["invocation_id"] == invocation_id:
                return row
        raise SettlementRefused(
            SETTLEMENT_UNKNOWN_INVOCATION,
            f"no invocation {invocation_id!r} was ever authorized on this run; "
            "Core settles only what it authorized and recorded",
        )

    def _check_identity(self, row: dict[str, Any], reported: SettledEffect) -> None:
        """Bind the settlement to the authorization Core recorded -- every field Core
        can check, checked. A settlement is a report ABOUT one specific authorized
        invocation; disagreeing with the record is a conflict, not a correction."""
        mismatched = [
            f"{field}: authorized {row[field]!r} != reported {getattr(reported, field)!r}"
            for field in ("tool", "args_digest")
            if row[field] != getattr(reported, field)
        ]
        if row["effect_class"] != reported.effect_class:
            mismatched.append(
                f"effect_class: authorized {row['effect_class']!r} != reported {reported.effect_class!r}"
            )
        if mismatched:
            raise SettlementRefused(
                SETTLEMENT_CONFLICT,
                "settlement identity disagrees with the recorded authorization: "
                + "; ".join(mismatched),
            )
        expected = expected_binding_digest(reported.tool, reported.args_digest)
        if reported.binding_digest != expected:
            raise SettlementRefused(
                SETTLEMENT_CONFLICT,
                "binding_digest does not bind the reported tool/args_digest pair",
                path="binding_digest",
            )

    def _re_evaluate_permission(self, reported: SettledEffect) -> None:
        """Ask Core's own permission question again, from the operator's profile.

        The authorization row already records the decision; re-asking is defense in
        depth -- the same pure evaluator, the same profile the wire authorize used, so
        the answer is deterministic. It can only disagree if Core's own inputs changed,
        and then the answer fails closed.
        """
        capability = CAPABILITY_BY_EFFECT.get(reported.effect_class)
        if capability is None:
            raise SettlementRefused(
                SETTLEMENT_UNTYPED_BODY,
                f"effect_class {reported.effect_class!r} has no capability projection",
                path="effect_class",
            )
        decision = core_permission.evaluate(self.profile, capability, reported.tool)
        if str(decision.outcome).upper() != "ALLOW":
            raise SettlementRefused(
                SETTLEMENT_UNAUTHORIZED,
                f"Core's own permission evaluation does not allow this settlement: "
                f"{decision.outcome} ({decision.matched_rule_id or 'no rule matched'})",
            )

    def _replay_verdict(
        self, run_id: str, reported: SettledEffect, row: dict[str, Any], authority_epoch: int
    ) -> SettlementResult:
        """Deterministic answer for an already-settled invocation.

        Same invocation + same facts + unchanged world -> the SAME settlement, returned
        idempotently (no second Observation, no second row). Anything else -- a
        different result, or a world that no longer hashes to what was settled --
        fails closed.
        """
        existing = self._recorded_observation(run_id, reported.invocation_id)
        if existing is None:
            raise SettlementRefused(
                SETTLEMENT_CONFLICT,
                f"invocation {reported.invocation_id!r} is settled but has no recorded "
                "observation; refusing rather than guessing what was settled",
            )
        candidate = self._observation_from_reported(reported)
        if candidate.model_dump(mode="json") != existing.model_dump(mode="json"):
            raise SettlementRefused(
                SETTLEMENT_CONFLICT,
                f"invocation {reported.invocation_id!r} is already settled with a "
                "different result; a conflicting settlement fails closed",
            )
        return SettlementResult(
            invocation_id=reported.invocation_id,
            settlement_state=row["state"],
            outcome=row["outcome"] or SETTLEMENT_OUTCOME_UNKNOWN,
            locators=[
                ref for ref in existing.evidence_refs if ref.startswith("file:")
            ],
            idempotent=True,
            decided_under_authority_epoch=authority_epoch,
        )

    def _observation_from_reported(self, reported: SettledEffect) -> Observation:
        """Build the Observation Core's own semantics produce for these facts.

        The write-effect shape is the internal path's (`ToolRuntime._apply_patch`):
        content-addressed `file:` locators, `affected_files`, and a `changes` row per
        path -- with every hash computed by Core from the file in Core's own workspace,
        never taken from the report. The `tool` is the reporter's own tool id: honest
        provenance of what executed, untouched by this seam.
        """
        status = ObservationStatus(reported.outcome)
        if reported.outcome == OUTCOME_SUCCEEDED and not reported.affected_paths:
            raise SettlementRefused(
                SETTLEMENT_UNTYPED_BODY,
                "a succeeded settlement must name the paths its effect produced",
                path="affected_paths",
            )
        resolved = [_portable_relative_path(path) for path in reported.affected_paths]
        changes: list[dict[str, Any]] = []
        evidence_refs: list[str] = []
        unreadable: list[str] = []
        for relative in resolved:
            if self.postimage is None:
                digest = self._hash_workspace_file(relative)
            else:
                proven, digest = self.postimage(relative)
                if proven and digest is None:
                    changes.append({"path": relative, "after_hash": None})
                    continue
                if not proven:
                    digest = None
            if digest is None:
                unreadable.append(relative)
                continue
            changes.append({"path": relative, "after_hash": digest})
            evidence_refs.append(file_locator(relative, digest))
        if reported.outcome == OUTCOME_SUCCEEDED and unreadable:
            # A succeeded write Core cannot verify in its own workspace is not a
            # settled one: the honest conclusion is OUTCOME_UNKNOWN (the same word
            # `settlement_outcome_for` assigns a partial effect), not a believed one.
            status = ObservationStatus.OUTCOME_UNKNOWN
        side_effect = {
            ObservationStatus.SUCCEEDED: SideEffectOutcome.APPLIED,
            ObservationStatus.FAILED: SideEffectOutcome.NONE,
            ObservationStatus.OUTCOME_UNKNOWN: SideEffectOutcome.UNKNOWN,
        }[status]
        return Observation(
            invocation_id=reported.invocation_id,
            tool=reported.tool,
            status=status,
            error_class=reported.error_class,
            data={"changes": changes} if status is not ObservationStatus.FAILED else {},
            exit_code=None,
            duration_ms=0,
            evidence_refs=evidence_refs,
            truncated=False,
            side_effect_outcome=side_effect,
            affected_files=resolved if status is not ObservationStatus.FAILED else [],
        )

    def _hash_workspace_file(self, relative: str) -> str | None:
        """sha256 of a workspace file, read by Core -- or None when Core cannot verify it.

        `relative` is already normalized and traversal-free (`_portable_relative_path`),
        so `workspace_root / relative` is inside the workspace by construction; the
        containment check below is belt-and-braces for exotic filesystems.
        """
        candidate = self.workspace_root / relative
        try:
            candidate.relative_to(self.workspace_root)
        except ValueError:
            return None
        try:
            return hashlib.sha256(candidate.read_bytes()).hexdigest()
        except OSError:
            return None

    def _lifecycle_from_row(self, row: dict[str, Any]) -> ToolSettlement:
        """Rebuild the invocation's lifecycle from the durable row, so the transitions
        applied here are the lifecycle's own and the row records one continuous story."""
        return ToolSettlement(
            invocation_id=row["invocation_id"],
            tool=row["tool"],
            effect_class=EffectClass(row["effect_class"]),
            args_digest=row["args_digest"],
            state=SettlementState(row["state"]),
            authorization_decision=row["authorization_decision"],
        )

    def _recorded_observation(self, run_id: str, invocation_id: str) -> Observation | None:
        for event in self.store.events(run_id):
            if event["event_type"] != "OBSERVATION":
                continue
            payload = event.get("payload") or {}
            if payload.get("invocation_id") == invocation_id:
                return Observation.model_validate(payload)
        return None

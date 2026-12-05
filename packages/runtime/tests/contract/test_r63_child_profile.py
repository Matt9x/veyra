"""R6.3 §16/§21/§22 — the child profile: closed step set, enforced limits, safe de-escalation.

These controls drive `run_delegated_read` directly, which is the point: the child execution is a
**bounded function**, so its bounds can be measured without a parent run around them. Every one of
them asserts an *enforcement* rather than a rendering — a context line saying `max_actions=2` is not
a bound, and this project has already been burned once by labels with no semantics (R3.7's REPAIR /
OBSERVE, recorded in `test_r37_production_controls`).
"""

from __future__ import annotations

import pytest

from fakecore import FakeCore
from zonghe_runtime.runtime import (
    ActionAuthorizer,
    Broker,
    ChildStepRefused,
    DelegationIdentity,
    DelegationScope,
    DelegationSpec,
    DelegationStatus,
    DeterministicToolAdapter,
    EffectClass,
    ExecutionLog,
    PermissionClass,
    Proposal,
    ProposalKind,
    ScriptedModelAdapter,
    ScriptedTurn,
    ToolRegistration,
    ToolRegistry,
    child_permitted_kinds,
    child_profile_refusal,
    run_delegated_read,
)

TARGET = "C-07::ev-07"


def _core() -> FakeCore:
    return FakeCore.allowing_all_actions(
        run_id="r63-child", required_evidence={("C-07", "ev-07")}
    )


def _read(digest: str, *, tool: str = "read-child", resource: str = "src/module_a/module.py"):
    return ScriptedTurn(
        Proposal(
            kind=ProposalKind.TOOL_CALL, action=tool, args_digest=digest, resource=resource
        )
    )


def _scope(*, tools=("read-child",), paths=("src/**",), actions=5, requests=5) -> DelegationScope:
    return DelegationScope(
        allowed_tool_ids=tuple(tools),
        allowed_paths=tuple(paths),
        max_actions=actions,
        max_model_requests=requests,
    )


def _spec(scope: DelegationScope) -> DelegationSpec:
    return DelegationSpec(
        identity=DelegationIdentity(
            delegation_id="d-child",
            parent_run_id="parent-run",
            child_run_id="parent-run:child-1",
            source_term_id=("OPEN_OBLIGATION", TARGET),
            issued_under_authority_epoch=0,
            task_authority_revision="rev-4",
            scope_digest=scope.digest(),
        ),
        scope=scope,
        objective=f"investigate {TARGET}",
    )


def _harness(*, scope, turns, effects=None):
    core = _core()
    registry = ToolRegistry(
        (
            ToolRegistration(
                tool_id="read-child",
                effect_class=EffectClass.PURE_READ,
                permission_class=PermissionClass.READ,
            ),
            ToolRegistration(
                tool_id="read-secret",
                effect_class=EffectClass.PURE_READ,
                permission_class=PermissionClass.READ,
            ),
        )
    )
    adapter = DeterministicToolAdapter(
        effects=effects if effects is not None else {"read-child": (("C-07", "ev-07"),)}
    )
    broker = Broker(registry=registry, authorizer=ActionAuthorizer(core=core), adapter=adapter)
    outcome = run_delegated_read(
        spec=_spec(scope),
        child_adapter=ScriptedModelAdapter(turns),
        broker=broker,
        authority_epoch=0,
        wall_time=0.0,
        child_log=ExecutionLog(run_id="parent-run:child-1", start_wall_time=0.0),
        child_context=lambda turn: None,
    )
    return outcome, adapter, broker


# ======================================================================================
# §21 — no nested delegation
# ======================================================================================


def test_delegate_is_unreachable_from_the_child_profile() -> None:
    """§21 — the closed set, and the typed refusal behind it."""
    from zonghe_runtime.runtime import StepKind

    permitted = child_permitted_kinds()
    assert StepKind.DELEGATE not in permitted, (
        "§21: DELEGATE must be unreachable from a child, even though it stays a globally defined "
        "StepKind"
    )
    assert StepKind.OBSERVE not in permitted and StepKind.REPAIR not in permitted
    assert permitted == frozenset(
        {StepKind.EXECUTE, StepKind.ASK_HUMAN, StepKind.PROPOSE_FINISH}
    )


def test_no_child_proposal_can_map_onto_delegate() -> None:
    """§21 — the strongest form of "DELEGATE is unreachable": **no proposal maps to it.**

    The child's kind mapper is total over the model's closed proposal vocabulary, and every one of
    its outcomes is a permitted child kind. So `DELEGATE` is not merely refused — it is
    *unreachable*: there is no proposal a child can make that would ask for it.
    """
    from zonghe_runtime.runtime import StepKind
    from zonghe_runtime.runtime.delegation import child_profile_kind_for

    permitted = child_permitted_kinds()
    mapped = {
        kind: child_profile_kind_for(Proposal(kind=kind)) for kind in ProposalKind
    }
    assert StepKind.DELEGATE not in set(mapped.values()), (
        f"a child proposal maps onto DELEGATE: {mapped}"
    )
    assert set(mapped.values()) <= permitted, (
        f"every proposal the model vocabulary permits maps to a permitted child kind; got {mapped}"
    )
    # The mapper is total: every member of the closed vocabulary has an answer.
    assert set(mapped) == set(ProposalKind)


def test_a_kind_outside_the_profile_is_refused_with_a_typed_reason(monkeypatch) -> None:
    """§21 — the refusal *mechanism*, exercised dynamically.

    The mapper is total, so to prove the refusal funnel is load-bearing rather than decorative the
    profile itself is narrowed (via `monkeypatch`) until an ordinary tool call falls outside it. The
    refusal must then fire, name the profile, and be a `ChildStepRefused` message rather than a
    generic failure — the same deliberate-removal discipline the rest of this project's controls use.
    """
    from zonghe_runtime.runtime import StepKind
    from zonghe_runtime.runtime import delegation as delegation_mod

    # Premise: with the real profile, an ordinary tool call is permitted.
    assert delegation_mod.child_profile_refusal(
        Proposal(kind=ProposalKind.TOOL_CALL, action="read-child")
    ) == ""

    # Narrow the profile so EXECUTE is no longer reachable, and re-check.
    monkeypatch.setattr(
        delegation_mod,
        "child_permitted_kinds",
        lambda: frozenset({StepKind.ASK_HUMAN, StepKind.PROPOSE_FINISH}),
    )
    reason = delegation_mod.child_profile_refusal(
        Proposal(kind=ProposalKind.TOOL_CALL, action="read-child")
    )
    assert reason, "the narrowed profile refused the tool call"
    assert "unreachable in the child profile" in reason
    assert "nested delegation" in reason, "the refusal names the §21 rule it enforces"


def test_the_refusal_type_is_part_of_the_delegation_vocabulary() -> None:
    """The refusal type is a `DelegationRefused`, so a caller can catch the delegation family."""
    from zonghe_runtime.runtime import DelegationRefused

    assert issubclass(ChildStepRefused, DelegationRefused)
    assert ChildStepRefused("x").args[0] == "x"


# ======================================================================================
# §22 — the scope limits are enforced
# ======================================================================================


def test_max_actions_is_enforced_and_exhaustion_is_a_typed_child_block() -> None:
    """§22 — four scripted reads with `max_actions=2` perform **exactly two** actions.

    Exhaustion is a typed BLOCKED result with the partial material the child did gather, and it
    implies nothing about the parent's task.
    """
    scope = _scope(actions=2, requests=8)
    outcome, adapter, _ = _harness(
        scope=scope,
        turns=[_read(f"c{i}") for i in range(4)],
    )

    assert outcome.actions_started == 2, (
        f"max_actions=2 must bound the child's actions (saw {outcome.actions_started})"
    )
    assert len([i for i in adapter.invocations if i.tool_id == "read-child"]) == 2
    assert outcome.result.status is DelegationStatus.BLOCKED
    assert outcome.budget_exhausted is True
    assert "max_actions=2" in outcome.result.blocked_reason
    # Partial material is returned rather than discarded (§22).
    assert outcome.result.material, "the reads it did perform are still returned as material"
    assert outcome.result.observations, "and their observations"


def test_max_model_requests_is_enforced_independently_of_actions() -> None:
    """§22 — `max_model_requests` bounds the child's turns even when it proposes no action."""
    scope = _scope(actions=10, requests=1)
    outcome, adapter, _ = _harness(
        scope=scope,
        turns=[_read("m1"), _read("m2"), _read("m3")],
    )

    assert outcome.model_requests == 1, (
        f"max_model_requests=1 must bound the child's turns (saw {outcome.model_requests})"
    )
    assert outcome.actions_started == 1
    assert outcome.result.status is DelegationStatus.BLOCKED
    assert "max_model_requests=1" in outcome.result.blocked_reason


def test_a_zero_action_scope_permits_no_action() -> None:
    """§22 — the boundary case: `max_actions=0` is a read-only child that may not read."""
    scope = _scope(actions=0, requests=3)
    outcome, adapter, _ = _harness(scope=scope, turns=[_read("z1")])

    assert outcome.actions_started == 0
    assert not adapter.invocations
    assert outcome.result.status is DelegationStatus.BLOCKED
    assert outcome.budget_exhausted is True


# ======================================================================================
# §16 — REQUEST_INPUT is an intentional safe de-escalation
# ======================================================================================


def test_request_input_returns_control_without_a_child_failure() -> None:
    """§16 — the child hands control back; the parent decides what happens next."""
    scope = _scope()
    outcome, adapter, _ = _harness(
        scope=scope,
        turns=[ScriptedTurn(Proposal(kind=ProposalKind.REQUEST_INPUT, rationale="need a human"))],
    )

    assert outcome.result.status is DelegationStatus.BLOCKED
    assert "INTENTIONAL_SAFE_DEESCALATION" in outcome.result.blocked_reason
    assert not outcome.budget_exhausted, (
        "a de-escalation is not a budget exhaustion — the two must stay distinguishable"
    )
    assert not adapter.invocations


# ======================================================================================
# §17 — the child's own finish is its claim
# ======================================================================================


def test_a_child_finish_becomes_the_result_claim_and_nothing_more() -> None:
    """§17/§27 — the child's own words become `claim`, rendered as an explicit UNTRUSTED CLAIM."""
    scope = _scope()
    outcome, _, _ = _harness(
        scope=scope,
        turns=[_read("c1"), ScriptedTurn(Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="I believe I am done"))],
    )

    assert outcome.result.status is DelegationStatus.RETURNED
    assert outcome.result.claim == "I believe I am done", (
        "the claim carries the child's own words verbatim (§17)"
    )
    assert "UNTRUSTED CLAIM (child said): I believe I am done" in outcome.result.as_material()


def test_a_child_that_never_finishes_still_returns_its_material() -> None:
    """A child that exhausts its turns without claiming anything still hands back what it found."""
    scope = _scope(actions=5, requests=2)
    outcome, _, _ = _harness(scope=scope, turns=[_read("c1"), _read("c2")])

    assert outcome.result.status is DelegationStatus.BLOCKED
    assert outcome.result.claim == ""
    assert outcome.result.material, "material is returned even with no claim"

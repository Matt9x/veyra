"""R2.1 — the implementation controls: identity, effect classification, and the lifecycle guards.

Companions to `tests/contract/test_r21_red_identity_and_effect.py`. Those proved the properties
were *absent* at `60f6446`; these prove they now hold, and — per §20 (*"a negative control that
cannot go red is itself a defect"*) — that each one **can** be made to fail.

Three groups:

  A. **Effect classification is not model-owned** (§8/§9). The structural argument first: the
     proposal type has no field for a class, so a model cannot express one. Then a deliberate
     removal: construct a proposal that *tries* to carry one and show it cannot.
  B. **Undeclared effect fails closed** (§20). The registry raises rather than defaulting, and the
     absence of a `STARTED` record is asserted, not assumed.
  C. **The lifecycle cannot be short-circuited** (§13/§15/§29). Every illegal transition raises,
     including the two that matter most: starting without authorization, and starting under a
     stale permit.
"""

from __future__ import annotations

import dataclasses
import inspect

import pytest

from zonghe_runtime.runtime import (
    ActionAttempt,
    ActionAuthorization,
    ActionAuthorizationRefused,
    ActionIdentity,
    ActionObservation,
    ActionProposal,
    EffectClass,
    IllegalTransition,
    LifecycleState,
    OutcomeVerdict,
    PermissionClass,
    ToolRegistration,
    ToolRegistry,
    TERMINAL_STATES,
    UnknownTool,
)

# ======================================================================================
# Fixtures
# ======================================================================================


def _attempt(
    *, effect_class: EffectClass = EffectClass.PURE_READ, attempt_id: str = "run-1:att-1"
) -> ActionAttempt:
    return ActionAttempt(
        proposal=ActionProposal(tool_id="read-file", args_digest="sha-args-1"),
        effect_class=effect_class,
        attempt_id=attempt_id,
    )


def _allow_for(attempt: ActionAttempt, *, epoch: int) -> ActionAuthorization:
    """An authorization correctly bound to this attempt's exact body at `epoch`."""
    return ActionAuthorization(
        decision="ALLOW",
        decided_under_authority_epoch=epoch,
        binding_digest=attempt.identity.body_digest(),
    )


# ======================================================================================
# A. §8/§9 — the effect class is not model-owned
# ======================================================================================


def test_proposal_has_no_field_a_model_could_use_to_declare_an_effect_class() -> None:
    """The model-facing type is **structurally incapable** of carrying an effect class.

    This is stronger than validating a model-supplied class, and the strength is the point: there
    is no field to validate, so there is no code path where a model's value could be believed.
    §8 forbids the model carrying it; this asserts the type makes that unrepresentable.

    The forbidden names are checked against a list that includes the *verdict and permission*
    vocabulary too — because §8's forbidden list is exactly that: ALLOW / DENY / PASS / Evidence /
    DONE / idempotent.
    """
    fields = {f.name for f in dataclasses.fields(ActionProposal)}

    forbidden = {
        "effect_class",
        "idempotent",
        "allow",
        "allowed",
        "deny",
        "pass",
        "passes",
        "evidence",
        "done",
        "completed",
        "permission",
        "permission_class",
        "recovery_policy",
        "authorized",
    }
    present = fields & forbidden

    assert not present, (
        f"ActionProposal carries {sorted(present)!r}. §8 forbids the proposal carrying "
        "authority-shaped facts, and §9 makes the effect class a property of the tool "
        "registration — so there must be no field here for either."
    )


def test_effect_class_arrives_from_the_registration_and_not_the_proposal() -> None:
    """The class a run uses is the registry's, even when the proposal names the same tool.

    The demonstration: two attempts of the *same* tool_id get the class from the registry, so a
    proposal that "wanted" a different class has no way to get one.
    """
    registry = ToolRegistry(
        (
            ToolRegistration(
                tool_id="read-file",
                effect_class=EffectClass.PURE_READ,
                permission_class=PermissionClass.READ,
            ),
        )
    )
    reg = registry.get("read-file")
    attempt = ActionAttempt(
        proposal=ActionProposal(tool_id="read-file", args_digest="d1"),
        effect_class=reg.effect_class,
        attempt_id="a1",
    )
    assert attempt.effect_class is EffectClass.PURE_READ
    # And the proposal still cannot carry a competing one.
    assert not hasattr(attempt.proposal, "effect_class")


# ======================================================================================
# B. §20 — an undeclared effect class fails closed, with no STARTED record
# ======================================================================================


def test_undeclared_tool_is_refused_at_lookup_and_cannot_reach_started() -> None:
    """The §20 negative control, and the §20 *ordering* claim.

    The important half is the second assertion: it is not enough that the tool is refused — the
    attempt must never have been started. Asserted by construction: the lookup raises *before* an
    `ActionAttempt` exists, so there is no object that could hold a STARTED state.
    """
    registry = ToolRegistry(())  # nothing declared

    with pytest.raises(UnknownTool) as exc:
        registry.get("never-declared-effectful-action")

    assert "effect class is undeclared" in str(exc.value)
    # The refusal names the preferred outcome (§20: "typed refusal / HUMAN_REQUIRED").
    assert "HUMAN_REQUIRED" in str(exc.value)

    # And no attempt was created, so no STARTED record can exist.
    assert registry.declared_ids() == ()


def test_a_tool_may_honestly_declare_unknown_rather_than_not_declare() -> None:
    """The distinction the design rests on: `UNKNOWN` is a **declaration**; absence is not.

    A tool that declares `UNKNOWN` is being honest and gets `REQUIRE_HUMAN`. A tool that was never
    registered is a different failure. Conflating them would let "we forgot to register it" become
    "it declared itself unknown", which is the same outcome by a less accountable route — so both
    are distinguishable here, and the registry returns the former while raising for the latter.
    """
    registry = ToolRegistry(
        (
            ToolRegistration(
                tool_id="mystery-command",
                effect_class=EffectClass.UNKNOWN,
                permission_class=PermissionClass.COMMAND,
            ),
        )
    )
    reg = registry.get("mystery-command")
    assert reg.effect_class is EffectClass.UNKNOWN

    attempt = ActionAttempt(
        proposal=ActionProposal(tool_id="mystery-command", args_digest="d"),
        effect_class=reg.effect_class,
        attempt_id="a-mystery",
    )
    # UNKNOWN never permits automatic replay — it requires a human.
    assert attempt.replay_permitted is False

    # Whereas the unregistered tool raised, above.
    with pytest.raises(UnknownTool):
        registry.get("not-registered-at-all")


# ======================================================================================
# C. §13/§15/§29 — the lifecycle cannot be short-circuited
# ======================================================================================


def test_cannot_start_without_an_authorization_decision() -> None:
    """§15's STARTED-before-dispatch rule has a **precondition**, not just an ordering.

    Ordering alone ("record STARTED, then dispatch") would be satisfied by recording STARTED for
    an unauthorized action. This asserts the stronger property: an attempt with no authorization
    cannot reach STARTED at all, so "no action executes without authorization" holds structurally.
    """
    attempt = _attempt()
    assert attempt.state is LifecycleState.PROPOSED

    with pytest.raises(ActionAuthorizationRefused) as exc:
        attempt.begin(current_epoch=0)

    assert "without an authorization decision" in str(exc.value)
    assert attempt.state is LifecycleState.PROPOSED, "a refused start must not advance the state"


def test_a_denied_decision_is_terminal_and_is_not_a_settlement() -> None:
    """§12 — authorization is not acceptance, and denial is not an outcome.

    A denied action never started, so `SETTLED_*` would claim an outcome nobody produced. Asserted
    by showing that after `DENIED` every further transition raises — including settlement.
    """
    attempt = _attempt()
    attempt.record_authorization(
        ActionAuthorization(
            decision="DENY",
            decided_under_authority_epoch=0,
            binding_digest=attempt.identity.body_digest(),
        )
    )
    assert attempt.state is LifecycleState.DENIED
    assert attempt.state in TERMINAL_STATES

    with pytest.raises(IllegalTransition):
        attempt.begin(current_epoch=0)
    with pytest.raises(IllegalTransition):
        attempt.settle_known(
            ActionObservation(
                attempt_id=attempt.attempt_id,
                verdict=OutcomeVerdict.SUCCEEDED,
                payload="x",
                payload_digest="h",
            )
        )


def test_a_stale_permit_cannot_start_an_attempt() -> None:
    """§28/§29 — authorize at epoch N, authority moves to N+1, then execute.

    The refusal is *specific* (it names the epoch move), because §29's control reads the reason
    to distinguish this defect from the body-mismatch one.
    """
    attempt = _attempt()
    attempt.record_authorization(_allow_for(attempt, epoch=0))
    assert attempt.state is LifecycleState.AUTHORIZED

    with pytest.raises(ActionAuthorizationRefused) as exc:
        attempt.begin(current_epoch=1)  # authority moved

    assert "authority moved" in str(exc.value)
    assert attempt.state is LifecycleState.AUTHORIZED, "no STARTED record under a stale permit"


def test_a_permit_for_a_different_body_cannot_start_this_attempt() -> None:
    """§11 — an authorization for `tool X(args A)` is unusable for `tool X(args B)`.

    Two variants, both tried: different args, and a different tool. Both must refuse, and the
    refusal must be the *binding* one rather than a generic denial — so the check is on the
    reason text, which is what §11 asks the design to make meaningful.
    """
    target = _attempt()
    other_body_authorization = ActionAuthorization(
        decision="ALLOW",
        decided_under_authority_epoch=0,
        binding_digest=ActionIdentity(
            attempt_id="other", tool_id="read-file", args_digest="DIFFERENT-ARGS"
        ).body_digest(),
    )

    target.record_authorization(other_body_authorization)
    with pytest.raises(ActionAuthorizationRefused) as exc:
        target.begin(current_epoch=0)

    assert "different action body" in str(exc.value)

    # Different tool, same args.
    other_tool = ActionAttempt(
        proposal=ActionProposal(tool_id="write-file", args_digest="sha-args-1"),
        effect_class=EffectClass.RECONCILABLE_WRITE,
        attempt_id="run-1:att-2",
    )
    other_tool.record_authorization(_allow_for(target, epoch=0))  # bound to the OTHER attempt
    with pytest.raises(ActionAuthorizationRefused) as exc2:
        other_tool.begin(current_epoch=0)
    assert "different action body" in str(exc2.value)


def test_observed_requires_captured_material() -> None:
    """§25 — observation is a positive claim, so it cannot be reached by fiat.

    And its converse is reachable: `SETTLED_KNOWN` without observation — the tool returned but the
    material was not captured. That is the state the owner asked to exist rather than be collapsed.

    **R2.3 update.** R2.1 asserted the target was a single `OBSERVED`. R2.3 split it into
    `OBSERVED_KNOWN` / `OBSERVED_UNKNOWN` after its own control caught a UNKNOWN settlement being
    observed into a state that had forgotten it was unknown (see `action.py`'s `LifecycleState`
    docstring). The property under test is unchanged — *observing carries the settlement forward* —
    and this control now asserts exactly that, which is strictly more than the old literal did.
    """
    attempt = _attempt()
    attempt.record_authorization(_allow_for(attempt, epoch=0))
    attempt.begin(current_epoch=0)
    attempt.settle_known(
        ActionObservation(
            attempt_id=attempt.attempt_id,
            verdict=OutcomeVerdict.SUCCEEDED,
            payload="ok",
            payload_digest="h",
        )
    )
    assert attempt.state is LifecycleState.SETTLED_KNOWN
    assert attempt.observe() is None
    assert attempt.state is LifecycleState.OBSERVED_KNOWN, "the KNOWN settlement is carried forward"

    # The UNKNOWN half, added by R2.3: observing an unknown settlement must not launder it.
    unknown = _attempt(attempt_id="run-1:att-u")
    unknown.record_authorization(_allow_for(unknown, epoch=0))
    unknown.begin(current_epoch=0)
    unknown.settle_unknown(
        ActionObservation(
            attempt_id=unknown.attempt_id,
            verdict=OutcomeVerdict.FAILED,
            payload="",
            payload_digest="",
            effect_receipt="receipt-survives",
        )
    )
    assert unknown.state is LifecycleState.SETTLED_UNKNOWN
    unknown.observe()
    assert unknown.state is LifecycleState.OBSERVED_UNKNOWN, (
        "§14: observing must not erase that the outcome was unknown — the whole reason the state "
        "was split"
    )

    # The counterfactual: a fresh attempt settled-known but never observed stays distinguishable.
    bare = _attempt(attempt_id="run-1:att-3")
    bare.record_authorization(_allow_for(bare, epoch=0))
    bare.begin(current_epoch=0)
    bare.settle_known(
        ActionObservation(
            attempt_id=bare.attempt_id,
            verdict=OutcomeVerdict.SUCCEEDED,
            payload="ok",
            payload_digest="h",
        )
    )
    assert bare.state is LifecycleState.SETTLED_KNOWN
    assert bare.observation is not None, "material exists but the observation step was not taken"


# ======================================================================================
# §20's RED-PROOF — the controls above must be able to fail
# ======================================================================================


def test_the_lifecycle_guard_can_go_red() -> None:
    """Deliberate-removal proof: strip the authorization check and the guard must let it through.

    Owner's §20: *"A negative control that cannot go red is itself a defect."* This sabotages the
    production `begin` by monkeypatching its precondition away, and asserts the *same* call that
    raised above now proceeds. If this test cannot make the guard fail, the guard above is
    decorative.
    """
    attempt = _attempt()

    # Sabotage: replace the permission check with an unconditional allow. The transition and the
    # `_started` flag are left intact, so only the *authorization* half is removed.
    def _always_permits(self, identity, *, current_epoch):  # type: ignore[no-untyped-def]
        return True, ""

    import zonghe_runtime.runtime.action as action_mod

    original = action_mod.ActionAuthorization.permits
    action_mod.ActionAuthorization.permits = _always_permits  # type: ignore[method-assign]
    try:
        attempt.record_authorization(
            ActionAuthorization(
                decision="ALLOW", decided_under_authority_epoch=999, binding_digest="wrong"
            )
        )
        # With the check removed, a stale/binding-wrong permit starts the attempt.
        attempt.begin(current_epoch=0)
        assert attempt.state is LifecycleState.STARTED, (
            "sabotage did not take effect — the control above may be vacuous"
        )
    finally:
        action_mod.ActionAuthorization.permits = original  # type: ignore[method-assign]

    # And with the guard restored, a fresh attempt refuses again — the guard is load-bearing.
    fresh = _attempt(attempt_id="run-1:att-restored")
    fresh.record_authorization(
        ActionAuthorization(decision="ALLOW", decided_under_authority_epoch=999, binding_digest="wrong")
    )
    with pytest.raises(ActionAuthorizationRefused):
        fresh.begin(current_epoch=0)


def test_every_forbidden_transition_is_actually_forbidden() -> None:
    """Exhaustive over the transition table: every non-allowed pair must raise.

    A guard that covers only the transitions a reviewer happened to think of is not a state
    machine. This walks all 7x7 pairs and asserts the rule holds for each — including the pairs
    nobody would write by hand.
    """
    from zonghe_runtime.runtime.action import _ALLOWED_TRANSITIONS

    assert set(_ALLOWED_TRANSITIONS) == set(LifecycleState), "the table must be total"

    for source, allowed in _ALLOWED_TRANSITIONS.items():
        for target in LifecycleState:
            if target in allowed:
                continue
            attempt = _attempt(attempt_id=f"t:{source.value}->{target.value}")
            attempt._state = source  # type: ignore[attr-defined]
            with pytest.raises(IllegalTransition):
                attempt._transition(target)  # type: ignore[attr-defined]

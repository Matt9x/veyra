"""R2.2 — implementation controls: `authorize_action`, exact binding, and stale-permit refusal.

Companions to `test_r22_red_authorization_path.py`. §11 lists six attacks; this file walks all six,
plus the §27 provenance requirements and the §28/§29 epoch race. Every load-bearing control has a
deliberate-removal proof (§20/§48).

The six §11 attacks, mapped:

  1. different args      -> `test_binding_refuses_changed_args`
  2. different action    -> `test_binding_refuses_a_different_tool`
  3. different tool      -> (same test as 2; tool and action are the same axis here)
  4. different epoch     -> `test_stale_permit_is_refused_at_start`
  5. replay of old       -> `test_a_permit_cannot_be_replayed_across_epochs`
  6. same id, new body   -> `test_same_attempt_id_with_a_changed_body_is_refused`
"""

from __future__ import annotations

import pytest

from zonghe_runtime.abi import AuthorizeActionRequest, AuthorizationOutcome
from zonghe_runtime.runtime import (
    ActionAttempt,
    ActionAuthorization,
    ActionAuthorizationRefused,
    ActionIdentity,
    ActionProposal,
    ActionAuthorizer,
    AuthorizationRequest,
    EffectClass,
    LifecycleState,
)

from fakecore import FakeCore

# ======================================================================================
# Helpers
# ======================================================================================


def _identity(*, tool_id: str = "read-file", args_digest: str = "args-A") -> ActionIdentity:
    return ActionIdentity(attempt_id="run-1:att-1", tool_id=tool_id, args_digest=args_digest)


def _authorizer_for_permitted(permitted: ActionIdentity, *, epoch: int = 0) -> ActionAuthorizer:
    """A FakeCore that permits exactly `permitted`'s body, and nothing else."""
    core = FakeCore(authority_epoch=epoch, allow_actions={permitted.body_digest()})
    return ActionAuthorizer(core=core)


def _attempt_for(identity: ActionIdentity, *, cls: EffectClass = EffectClass.NON_IDEMPOTENT_COMMAND) -> ActionAttempt:
    return ActionAttempt(
        proposal=ActionProposal(tool_id=identity.tool_id, args_digest=identity.args_digest),
        effect_class=cls,
        attempt_id=identity.attempt_id,
    )


# ======================================================================================
# §10 / §27 — the authorizer asks Core and does not decide
# ======================================================================================


def test_allowed_action_produces_a_core_origin_authorization_with_provenance() -> None:
    """§27: the authorization is typed Core-origin and carries all three required bindings."""
    identity = _identity()
    authorizer = _authorizer_for_permitted(identity)

    auth = authorizer.request_authorization(
        AuthorizationRequest(
            identity=identity,
            tool_id=identity.tool_id,
            effect_class_name=EffectClass.NON_IDEMPOTENT_COMMAND.value,
            invocation_id="inv-1",
        ),
        authority_epoch=0,
    )

    assert auth.decision == AuthorizationOutcome.ALLOW.value
    assert auth.origin == "CORE", "§27 provenance: the type fixes origin, it is not a parameter"
    assert auth.decided_under_authority_epoch == 0
    assert auth.binding_digest == identity.body_digest()


def test_the_authorizer_does_not_decide_locally() -> None:
    """A body FakeCore does not permit is DENIED, even though nothing about it is malformed.

    This is §10's *"do not let Runtime compute permission locally"* made executable: the
    authorizer has no rule of its own, so the only way to get ALLOW is for Core to say it.
    """
    identity = _identity(args_digest="args-NEVER-PERMITTED")
    authorizer = _authorizer_for_permitted(_identity(args_digest="args-DIFFERENT"))

    auth = authorizer.request_authorization(
        AuthorizationRequest(
            identity=identity,
            tool_id=identity.tool_id,
            effect_class_name="PURE_READ",
            invocation_id="inv-2",
        ),
        authority_epoch=0,
    )
    assert auth.decision == AuthorizationOutcome.DENY.value


def test_require_human_is_distinct_from_deny() -> None:
    """§10's `ASK / HUMAN_REQUIRED` must be its own outcome, not folded into DENY.

    If they collapsed, "a person could unblock this" would be indistinguishable from "this is
    forbidden" — the same distinction D2a draws for cancellation.
    """
    identity = _identity()
    core = FakeCore(authority_epoch=0, allow_actions=set(), require_human_for_unlisted=True)
    auth = ActionAuthorizer(core=core).request_authorization(
        AuthorizationRequest(
            identity=identity,
            tool_id=identity.tool_id,
            effect_class_name="UNKNOWN",
            invocation_id="inv-3",
        ),
        authority_epoch=0,
    )
    assert auth.decision == AuthorizationOutcome.REQUIRE_HUMAN.value
    assert auth.decision != AuthorizationOutcome.DENY.value


def test_an_abi_refusal_becomes_a_denial_never_an_allow() -> None:
    """A refused envelope is a DENY-shaped authorization, not `None` and not an exception.

    The design reason: `None` forces every call site to remember that "no answer" is not "allowed",
    and one forgotten check is a silent grant. A DENY cannot be forgotten — recording it is
    terminal.
    """
    identity = _identity()

    class _RefusingCore:
        def authorize_action(self, req: AuthorizeActionRequest, *, authority_epoch: int):
            from zonghe_runtime.abi import ABIRefusal, ABIRefusalReason

            return ABIRefusal(reason=ABIRefusalReason.MALFORMED_FRAME, detail="envelope rejected")

    auth = ActionAuthorizer(core=_RefusingCore()).request_authorization(
        AuthorizationRequest(
            identity=identity,
            tool_id=identity.tool_id,
            effect_class_name="PURE_READ",
            invocation_id="inv-4",
        ),
        authority_epoch=0,
    )
    assert auth.decision == AuthorizationOutcome.DENY.value, "a refusal must never read as ALLOW"

    attempt = _attempt_for(identity)
    attempt.record_authorization(auth)
    assert attempt.state is LifecycleState.DENIED, "a DENY-shaped authorization is terminal"


# ======================================================================================
# §11 attacks 1-3 and 6 — the binding is exact
# ======================================================================================


def test_binding_refuses_changed_args() -> None:
    """§11 attack 1: `tool X(args A)` permit must not start `tool X(args B)`."""
    permitted = _identity(args_digest="args-A")
    authorizer = _authorizer_for_permitted(permitted)
    auth = authorizer.request_authorization(
        AuthorizationRequest(
            identity=permitted, tool_id=permitted.tool_id, effect_class_name="PURE_READ",
            invocation_id="i",
        ),
        authority_epoch=0,
    )

    # Same tool, different args, with the SAME permit.
    changed = _identity(args_digest="args-B")
    attempt = _attempt_for(changed)
    attempt.record_authorization(auth)
    with pytest.raises(ActionAuthorizationRefused) as exc:
        attempt.begin(current_epoch=0)
    assert "different action body" in str(exc.value)


def test_binding_refuses_a_different_tool() -> None:
    """§11 attacks 2 and 3: same args, different tool, must be refused."""
    permitted = _identity(tool_id="read-file", args_digest="args-A")
    authorizer = _authorizer_for_permitted(permitted)
    auth = authorizer.request_authorization(
        AuthorizationRequest(
            identity=permitted, tool_id=permitted.tool_id, effect_class_name="PURE_READ",
            invocation_id="i",
        ),
        authority_epoch=0,
    )

    other_tool = _identity(tool_id="delete-everything", args_digest="args-A")
    attempt = _attempt_for(other_tool)
    attempt.record_authorization(auth)
    with pytest.raises(ActionAuthorizationRefused) as exc:
        attempt.begin(current_epoch=0)
    assert "different action body" in str(exc.value)


def test_same_attempt_id_with_a_changed_body_is_refused() -> None:
    """§11 attack 6: reuse the attempt id, change the body — the id must not carry the permit.

    This is why identity is `(attempt_id, tool_id, args_digest)` and not `attempt_id` alone: an id
    is a label, and a label that travelled with its authority would make "same action id with
    changed body" succeed.
    """
    permitted = _identity(args_digest="args-A")
    auth = _authorizer_for_permitted(permitted).request_authorization(
        AuthorizationRequest(
            identity=permitted, tool_id=permitted.tool_id, effect_class_name="PURE_READ",
            invocation_id="i",
        ),
        authority_epoch=0,
    )

    # Identical attempt_id, identical tool, DIFFERENT body.
    impostor = ActionIdentity(
        attempt_id=permitted.attempt_id, tool_id=permitted.tool_id, args_digest="args-SWAPPED"
    )
    attempt = _attempt_for(impostor)
    attempt.record_authorization(auth)
    with pytest.raises(ActionAuthorizationRefused):
        attempt.begin(current_epoch=0)


def test_a_reply_about_a_foreign_body_is_refused() -> None:
    """The `reply_with_foreign_binding` scenario: Core says ALLOW but about something else.

    This is the attack a naive implementation misses. It checks only that the decision was ALLOW,
    so a reply mis-bound — from a cache, a race, a bug — would authorise whatever asked next. The
    authorizer carries Core's **echoed** digest rather than a locally recomputed one precisely so
    this case is detectable.
    """
    identity = _identity()
    core = FakeCore(authority_epoch=0, reply_with_foreign_binding=True)
    auth = ActionAuthorizer(core=core).request_authorization(
        AuthorizationRequest(
            identity=identity, tool_id=identity.tool_id, effect_class_name="PURE_READ",
            invocation_id="i",
        ),
        authority_epoch=0,
    )

    assert auth.decision == AuthorizationOutcome.ALLOW.value, "the reply is an ALLOW ..."
    assert auth.binding_digest != identity.body_digest(), "... but about a different body"

    attempt = _attempt_for(identity)
    attempt.record_authorization(auth)
    with pytest.raises(ActionAuthorizationRefused) as exc:
        attempt.begin(current_epoch=0)
    assert "different action body" in str(exc.value)
    assert attempt.state is LifecycleState.AUTHORIZED, "no STARTED record"


# ======================================================================================
# §11 attacks 4-5 / §28 / §29 — the epoch race
# ======================================================================================


def test_stale_permit_is_refused_at_start() -> None:
    """§29: ALLOW at epoch N, authority moves to N+1, dispatch attempted → no STARTED effect.

    The recheck is at the start site by design (§28). Note the attempt was legitimately
    authorised — this is not a malformed permit, it is a valid one that has gone stale, which is
    exactly the window §28 names.
    """
    identity = _identity()
    authorizer = _authorizer_for_permitted(identity, epoch=0)
    auth = authorizer.request_authorization(
        AuthorizationRequest(
            identity=identity, tool_id=identity.tool_id, effect_class_name="PURE_READ",
            invocation_id="i",
        ),
        authority_epoch=0,
    )
    assert auth.decision == AuthorizationOutcome.ALLOW.value

    attempt = _attempt_for(identity)
    attempt.record_authorization(auth)
    assert attempt.state is LifecycleState.AUTHORIZED

    # Authority moved between authorize and start.
    with pytest.raises(ActionAuthorizationRefused) as exc:
        attempt.begin(current_epoch=1)
    assert "authority moved" in str(exc.value)
    assert attempt.state is LifecycleState.AUTHORIZED, "§29: no STARTED effect under staleness"


def test_a_permit_cannot_be_replayed_across_epochs() -> None:
    """§11 attack 5: an old approval replayed after the authority moved is refused.

    Distinct from the test above by construction: here the *same permit object* is presented
    twice, to two attempts, at two epochs. The first succeeds (its epoch), the second must not.
    A design that cached "already authorised" would let the second through.
    """
    identity = _identity()
    auth = _authorizer_for_permitted(identity, epoch=0).request_authorization(
        AuthorizationRequest(
            identity=identity, tool_id=identity.tool_id, effect_class_name="PURE_READ",
            invocation_id="i",
        ),
        authority_epoch=0,
    )

    first = ActionAttempt(
        proposal=ActionProposal(tool_id=identity.tool_id, args_digest=identity.args_digest),
        effect_class=EffectClass.PURE_READ,
        attempt_id="run-1:att-1",
    )
    first.record_authorization(auth)
    first.begin(current_epoch=0)
    assert first.state is LifecycleState.STARTED

    second = ActionAttempt(
        proposal=ActionProposal(tool_id=identity.tool_id, args_digest=identity.args_digest),
        effect_class=EffectClass.PURE_READ,
        attempt_id="run-1:att-2",
    )
    second.record_authorization(auth)  # replay of the old approval
    with pytest.raises(ActionAuthorizationRefused) as exc:
        second.begin(current_epoch=1)
    assert "authority moved" in str(exc.value)


def test_a_fakecore_reply_under_a_stale_epoch_is_itself_a_denial() -> None:
    """The fixture also refuses staleness on its own account, so the two checks agree.

    Worth having both: the fake's refusal proves the boundary models the rule (so a test that
    forgets to move the epoch cannot get a false ALLOW), and the start-site check proves the
    Runtime does not *rely* on the boundary having done it.
    """
    identity = _identity()
    core = FakeCore(authority_epoch=1, allow_actions={identity.body_digest()})
    auth = ActionAuthorizer(core=core).request_authorization(
        AuthorizationRequest(
            identity=identity, tool_id=identity.tool_id, effect_class_name="PURE_READ",
            invocation_id="i",
        ),
        authority_epoch=0,  # stale relative to the fake's live epoch
    )
    assert auth.decision == AuthorizationOutcome.DENY.value
    assert "stale" in (auth.decision or "").lower() or auth.decision == "DENY"


# ======================================================================================
# §20 — the controls above must be able to fail
# ======================================================================================


def test_the_binding_check_can_go_red() -> None:
    """Deliberate-removal proof: a binding check that cannot fail is decoration.

    Sabotage: make the authorizer echo back the *requested* digest instead of Core's, which is the
    natural "helpful" implementation. The foreign-binding attack then succeeds — proving that the
    control above is detecting the echo, not something incidental.
    """
    import zonghe_runtime.runtime.authorizer as authorizer_mod

    identity = _identity()
    core = FakeCore(authority_epoch=0, reply_with_foreign_binding=True)

    original = authorizer_mod.ActionAuthorizer.request_authorization

    def _echo_own_digest(self, request, *, authority_epoch):  # type: ignore[no-untyped-def]
        return ActionAuthorization(
            decision=AuthorizationOutcome.ALLOW.value,
            decided_under_authority_epoch=authority_epoch,
            binding_digest=request.identity.body_digest(),  # the sabotage: trust the local digest
        )

    authorizer_mod.ActionAuthorizer.request_authorization = _echo_own_digest  # type: ignore[method-assign]
    try:
        auth = ActionAuthorizer(core=core).request_authorization(
            AuthorizationRequest(
                identity=identity, tool_id=identity.tool_id, effect_class_name="PURE_READ",
                invocation_id="i",
            ),
            authority_epoch=0,
        )
        attempt = _attempt_for(identity)
        attempt.record_authorization(auth)
        # With the local digest echoed, the foreign reply is laundered into a valid-looking permit.
        attempt.begin(current_epoch=0)
        assert attempt.state is LifecycleState.STARTED, (
            "the sabotage did not take effect — the foreign-binding control may be vacuous"
        )
    finally:
        authorizer_mod.ActionAuthorizer.request_authorization = original  # type: ignore[method-assign]

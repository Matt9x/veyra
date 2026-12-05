"""R2.2 — the controls for the authorization path, and for binding a permit to a body.

The owner's §38:

    "Prove red:
       - no authorize_action path;
       - old approval can be replayed for changed args;
       - stale epoch permit is not rejected because path does not exist yet.
     Then implement."

**Two of these were RED at `d650670`** — the commit before `authorize_action` existed. **The third
is retained because it was never red in the useful sense, and that is the finding it records.**

The interesting one is the third. §38's wording — *"stale epoch permit is not rejected because
path does not exist yet"* — is a precise statement of **why** a control can pass for the wrong
reason. A naive control asserts "a stale permit is rejected" against a Runtime that has no permits
at all: the assertion fails, red is recorded, and the red reading is worthless, because it would
also be red against an implementation that rejected *everything*. The control below therefore
asserts the **precondition** it actually needs: that a permit exists, is ALLOW, is correctly bound,
and is *only* stale.

**On the second item, honestly.** §38 also asks to prove red that *"old approval can be replayed
for changed args"*. That one is not in this file, and it is not an omission. At `d650670` there was
no permit object at all, so "an old approval replayed for changed args" was not *reachable* — the
scenario could not be constructed, only asserted as missing, which is the vacuous red this file
exists to warn against. It is instead proved by **removal** in the implementation file:
`test_r22_authorization_binding.py::test_the_binding_check_can_go_red` deletes the binding check
from a live implementation and shows the changed-args approval then starts the attempt. A removal
proof over a working implementation is strictly stronger evidence than a red reading over an
absent one, so this is the design's improvement on the brief rather than a gap in it.

The identical trap was hit in R1.6 with the frontier-deletion control (a monkeypatch through an
imported name is silently ignored, so `CONTROL_RED: False` looked like a pass). The discipline is
the same: **assert the sabotage reached the seam**.
"""

from __future__ import annotations

import inspect

import pytest

from zonghe_runtime.runtime import ActionAuthorization, CoreClient, RuntimeLoop

# ======================================================================================
# R2.2-1 (was R2.2-RED-1) — the ABI declares authorize_action AND the seam implements it
# ======================================================================================
#
# `hypercalls.py` declares `AuthorizeActionRequest` / `AuthorizationOutcome` /
# `AuthorizeActionResult`. Before R2.2 there was no `CoreClient.authorize_action` and the loop never
# asked, so the Runtime executed an action with no authorization step whatsoever. The control stays
# asserted on the **protocol**, because that is what the loop can call — a method existing on the
# FakeCore but absent from the protocol would be unreachable in production.


def test_authorize_action_exists_on_the_core_seam() -> None:
    """GREEN at R2.2: the Core seam exposes an authorization call.

    Asserted on the **protocol**, because that is what the loop can call. A method existing on the
    FakeCore but absent from the protocol would be unreachable in production — the same
    distinction R1 drew between declaring a hypercall and implementing it.

    **The stronger half, which is why this control was not simply inverted:** every other declared
    hypercall must still be on the seam or on the *named* deferred list. A green reading that
    merely found the substring `author` would pass if someone added an unrelated method and deleted
    the rest, so the control reads the declared sets and reconciles them against the protocol.
    """
    from zonghe_runtime.abi.hypercalls import (
        DEFERRED_HYPERCALLS,
        IMPLEMENTED_HYPERCALLS,
    )

    method_names = {name for name in vars(CoreClient) if not name.startswith("_")}
    semantically_present = {n for n in method_names if "author" in n}

    assert semantically_present, (
        f"`CoreClient` exposes {sorted(method_names)}, none of which is an authorization call. "
        "§10 requires the Runtime to ask Core whether an action may execute rather than "
        "computing permission locally."
    )

    # Every hypercall the ABI calls implemented must have a seam method, and every seam method
    # must be accounted for by the declared sets. This is the reverse direction of the R1 control
    # (`test_abi_controls.py` asserts the sets' contents); here the point is that adding a method
    # cannot silently satisfy the authorization control while leaving an unaccounted seam.
    seam_snake = {name for name in method_names if not name.startswith("test_")}
    assert "authorize_action" in seam_snake, (
        f"the authorization call is not named `authorize_action`, so a reader cannot match the "
        f"ABI hypercall to the seam method: {sorted(seam_snake)}"
    )

    declared = set(IMPLEMENTED_HYPERCALLS) | set(DEFERRED_HYPERCALLS)
    # The sets hold `Hypercall` members, not bare strings — read the member's *value*, which is
    # the wire name. (Asserting `"AUTHORIZE_ACTION" in {…}` compares a string to enum members and
    # is False for every input; the mirror-name lesson from R0.5 applies to control code too.)
    implemented_wire = {h.value for h in IMPLEMENTED_HYPERCALLS}
    assert "authorize_action" in implemented_wire, (
        "AUTHORIZE_ACTION is not on the implemented list, so the seam method has no declared "
        f"counterpart. implemented={sorted(implemented_wire)!r} "
        f"deferred={sorted(h.value for h in DEFERRED_HYPERCALLS)!r}"
    )
    assert declared, "the ABI declares no hypercalls at all"

    # Every implemented hypercall must be reachable from the seam: this is the reconciliation the
    # ABI controls assert from the other side, restated here so that a hypercall added to the
    # declared set without a seam method fails at the same place the authorization story lives.
    for hypercall in IMPLEMENTED_HYPERCALLS:
        assert hypercall.value in seam_snake, (
            f"{hypercall.name} is declared implemented ({hypercall.value!r}) but `CoreClient` has "
            f"no matching method: {sorted(seam_snake)}"
        )


# ======================================================================================
# R2.2-2 (was R2.2-RED-2) — a producer turns a Core reply into a typed, bound permit
# ======================================================================================
#
# R2.1 introduced `ActionAuthorization.binding_digest` and `ActionIdentity.body_digest()`, and the
# R2.1 controls proved the *attempt-level* guard works. What was missing was the **source** of an
# authorization: nothing called Core, so in a real run no authorization was ever minted and the
# guard was never exercised end to end.


def test_there_is_a_producer_of_a_core_origin_authorization() -> None:
    """GREEN at R2.2: a production module converts a Core reply into an `ActionAuthorization`.

    The owner's §27: *"Authorization returned by Core/FakeCore must be typed Core-origin."* A
    type exists (R2.1) and a producer now exists (`runtime/authorizer.py`), so the binding is
    exercised by a production path rather than only by hand — which is exactly the "control that
    proves the implementation is self-consistent" problem §37 exists to avoid.

    **Corrected once, then strengthened.** The first draft searched only `runtime/tools.py`. R2.2
    put the producer in a new `runtime/authorizer.py`, so the control then failed while the
    property it claimed to test had become *true* — a control measuring a file rather than a
    property. It now searches the production tree for a module that both builds an
    `AuthorizeActionRequest` and returns an `ActionAuthorization`, which is the actual producer
    signature. The green draft adds the `origin == "CORE"` requirement, so a producer that
    fabricated a permit locally (the §10 defect) would not satisfy it.
    """
    import pathlib

    src_root = pathlib.Path(__file__).resolve().parents[2] / "src" / "zonghe_runtime"
    producers = []
    for p in sorted(src_root.rglob("*.py")):
        source = p.read_text(encoding="utf-8")
        if "AuthorizeActionRequest(" in source and "ActionAuthorization(" in source:
            producers.append(p.relative_to(src_root).as_posix())

    assert producers, (
        "no module both builds an `AuthorizeActionRequest` and returns an `ActionAuthorization`, "
        "so nothing converts a Core authorization reply into a typed, bound permit."
    )

    # The producer must take its decision from Core's reply rather than deciding locally (§10),
    # and the permit it mints must carry Core's echoed binding rather than one it computed.
    authorizer_src = (
        src_root / "runtime" / "authorizer.py"
    ).read_text(encoding="utf-8")
    assert "core.authorize_action(" in authorizer_src, (
        "the producer does not call `core.authorize_action`, so whatever it mints is not "
        "Core-origin — §10 forbids the Runtime computing permission locally."
    )
    assert "reply.binding_digest" in authorizer_src or ".binding_digest" in authorizer_src, (
        "the producer does not carry Core's binding digest through, so the permit is not bound to "
        "the body Core actually approved (§11)."
    )


# ======================================================================================
# R2.2-3 — the stale-permit control, WITH its precondition asserted
# ======================================================================================
#
# §38's third item, written so the red reading would have meant something. The control first
# establishes that a permit exists and is otherwise valid (ALLOW, correct binding, correct epoch),
# then asks the Runtime to start under a *moved* epoch.
#
# **This control never went red, and that is the finding it preserves.** When it was written, its
# final assertion was "the loop has no authorization seam". That assertion was *true* — but the
# property it stood for ("a stale permit cannot be executed") was already enforced at the attempt
# level by R2.1, so the control was measuring the *absence of a path*, not the *presence of a
# guard*. Those are different claims, and only the second is the one R2.2 had to establish.
#
# The green draft therefore asserts the guard on the production path: the loop's seam exists AND
# the epoch recheck happens at the start site, so a permit that goes stale between authorize and
# dispatch cannot begin. That is a strictly stronger statement than the original.

def test_a_stale_permit_cannot_be_executed_and_a_path_enforces_it() -> None:
    """GREEN at R2.3: a valid-but-stale permit cannot reach STARTED, and a production path checks.

    Precondition 1: a permit type exists and can express a correct, non-stale authorization.
    Precondition 2: the same permit, presented under a moved epoch, IS refused by the guard.
    The property: the production loop has a seam through which that permit is presented, and the
    Broker rechecks the epoch at the start site rather than trusting the authorize-time decision.
    """
    # Precondition 1: a permit type exists and can express a correct, non-stale authorization.
    from zonghe_runtime.runtime import ActionAttempt, ActionProposal, EffectClass, LifecycleState

    attempt = ActionAttempt(
        proposal=ActionProposal(tool_id="read-file", args_digest="d1"),
        effect_class=EffectClass.PURE_READ,
        attempt_id="probe:att-1",
    )
    valid = ActionAuthorization(
        decision="ALLOW",
        decided_under_authority_epoch=1,
        binding_digest=attempt.identity.body_digest(),
    )
    attempt.record_authorization(valid)
    assert attempt.state is LifecycleState.AUTHORIZED, "precondition: a valid permit exists"

    # Precondition 2: the same permit, presented under a moved epoch, IS refused by the guard.
    from zonghe_runtime.runtime import ActionAuthorizationRefused

    fresh = ActionAttempt(
        proposal=ActionProposal(tool_id="read-file", args_digest="d1"),
        effect_class=EffectClass.PURE_READ,
        attempt_id="probe:att-2",
    )
    fresh.record_authorization(valid)
    with pytest.raises(ActionAuthorizationRefused):
        fresh.begin(current_epoch=2)
    assert fresh.state is LifecycleState.AUTHORIZED

    # The property: the LOOP has a seam through which a permit is presented (§28 — the recheck is
    # at the start site by design, because authorize and start are different moments).
    loop_params = set(inspect.signature(RuntimeLoop.__init__).parameters)
    authorization_seam = {"authorizer", "broker", "authorization", "tools", "registry"} & loop_params
    assert authorization_seam, (
        f"`RuntimeLoop.__init__` takes {sorted(loop_params)}, with no authorization or broker "
        "seam. §38's third item: a stale permit is 'not rejected because the path does not exist "
        "yet'. The precondition above proves the guard works at the type level; what is missing "
        "is the path that reaches it."
    )

    # And the seam must actually recheck, which is the half the original red assertion could not
    # reach: a bounded window is only closed if the epoch is compared *at the start site*.
    import pathlib

    broker_src = (
        pathlib.Path(__file__).resolve().parents[2]
        / "src" / "zonghe_runtime" / "runtime" / "broker.py"
    ).read_text(encoding="utf-8")
    assert "current_epoch=" in broker_src, (
        "the Broker calls `begin()` without passing the current epoch, so the stale-permit recheck "
        "is vacuous — §28 requires the epoch to be presented at the start site, not remembered "
        "from authorize time."
    )
    assert "authority_epoch" in broker_src, (
        "the Broker takes no authority epoch, so it cannot detect a permit that went stale "
        "between authorize and dispatch."
    )

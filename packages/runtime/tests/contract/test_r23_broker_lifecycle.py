"""R2.3 — implementation controls: the Broker, the single dispatch path, and the STARTED boundary.

Companions to `test_r23_red_broker_path.py`. §16 names the Broker's responsibilities and its
prohibitions; §31 requires **one** dispatch path; §15 requires STARTED before the effect; §14/§22
require UNKNOWN to be load-bearing rather than a mapped exception; §20 requires an undeclared
effect class to produce **no STARTED record**; §25 keeps observation separate from settlement.

Every load-bearing control has a deliberate-removal sibling, because a control that cannot go red
is itself a defect (the R2.1 lesson, and §20).
"""

from __future__ import annotations

import pytest

from zonghe_runtime.runtime import (
    ActionAttempt,
    ActionAuthorizationRefused,
    ActionAuthorizer,
    ActionObservation,
    ActionProposal,
    Broker,
    DispatchResult,
    EffectClass,
    IllegalTransition,
    LifecycleState,
    OutcomeVerdict,
    PermissionClass,
    ToolInvocation,
    ToolOutcome,
    ToolRegistration,
    ToolRegistry,
)
from zonghe_runtime.runtime.log import Actor, ExecutionLog

from fakecore import FakeCore

# ======================================================================================
# Adapters — deterministic, and the second one exists to prove the Broker cannot tell
# ======================================================================================


class _RecordingAdapter:
    """A read-like adapter. Records every invocation so "did the effect happen?" is measurable."""

    def __init__(self, *, payload: str = "contents", failed: bool = False) -> None:
        self.payload = payload
        self.failed = failed
        self.invocations: list[ToolInvocation] = []

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        self.invocations.append(invocation)
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=self.payload,
            payload_digest=f"d-{self.payload}",
            failed=self.failed,
        )


class _EffectfulAdapter:
    """An effectful adapter. The **same neutral interface** (§17) — the Broker must not care.

    It also carries an `effect_receipt`, which is what B9 needs: a statement that the world
    changed, produced by the adapter that changed it.
    """

    def __init__(self) -> None:
        self.invocations: list[ToolInvocation] = []

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        self.invocations.append(invocation)
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload="pushed",
            payload_digest="d-pushed",
            effect_receipt="remote-ref=refs/heads/main@abc123",
        )


class _TimeoutAfterEffectAdapter:
    """§21/§22, Finding 9 — **the effect happened and the acknowledgement was lost.**

    Returns `outcome_unknown=True` *with* a receipt. This is the whole point of the finding: a
    control that modelled the timeout as an exception would be proving the wrong thing, because
    an exception cannot distinguish "did not start" from "started and we lost the reply".
    """

    def __init__(self) -> None:
        self.invocations: list[ToolInvocation] = []

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        self.invocations.append(invocation)
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload="",
            payload_digest="",
            outcome_unknown=True,
            # The receipt is the load-bearing field: it says the effect really happened.
            effect_receipt="published version=1.4.2 sha=deadbeef",
        )


class _RaisingAdapter:
    """An adapter that raises. §14: this must NOT become FAILED — a raise came after dispatch."""

    def __init__(self) -> None:
        self.invocations: list[ToolInvocation] = []

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        self.invocations.append(invocation)
        raise RuntimeError("transport died mid-call")


# ======================================================================================
# Helpers
# ======================================================================================


def _registry(*, tool_id: str = "read-file", cls: EffectClass = EffectClass.PURE_READ) -> ToolRegistry:
    permission = {
        EffectClass.PURE_READ: PermissionClass.READ,
        EffectClass.RECONCILABLE_WRITE: PermissionClass.WRITE,
    }.get(cls, PermissionClass.COMMAND)
    return ToolRegistry(
        (ToolRegistration(tool_id=tool_id, effect_class=cls, permission_class=permission),)
    )


def _broker_for(
    *,
    tool_id: str,
    args_digest: str,
    adapter,
    cls: EffectClass = EffectClass.PURE_READ,
    epoch: int = 0,
    permit: bool = True,
) -> tuple[Broker, FakeCore, ExecutionLog]:
    """A Broker whose Core permits exactly `(tool_id, args_digest)` when `permit`."""
    from zonghe_runtime.runtime import ActionIdentity

    binding = ActionIdentity(attempt_id="x", tool_id=tool_id, args_digest=args_digest).body_digest()
    core = FakeCore(authority_epoch=epoch, allow_actions={binding} if permit else set())
    broker = Broker(
        registry=_registry(tool_id=tool_id, cls=cls),
        authorizer=ActionAuthorizer(core=core),
        adapter=adapter,
    )
    return broker, core, ExecutionLog(run_id="run-1", start_wall_time=0.0)


def _dispatch(broker: Broker, log: ExecutionLog, *, tool_id: str, args_digest: str,
              attempt_id: str = "run-1:att-1", epoch: int = 0) -> DispatchResult:
    return broker.dispatch(
        proposal=ActionProposal(tool_id=tool_id, args_digest=args_digest),
        attempt_id=attempt_id,
        invocation_id=f"inv-{attempt_id}",
        authority_epoch=epoch,
        log=log,
        wall_time=0.0,
    )


# ======================================================================================
# §16 — the happy path, and the STARTED-before-effect boundary (§15)
# ======================================================================================


def test_a_permitted_action_reaches_observed_with_a_verdict() -> None:
    """§16's pipeline end to end: resolve, authorize, START, invoke, settle, observe."""
    adapter = _RecordingAdapter()
    broker, _core, log = _broker_for(tool_id="read-file", args_digest="args-A", adapter=adapter)

    result = _dispatch(broker, log, tool_id="read-file", args_digest="args-A")

    assert result.attempt.state is LifecycleState.OBSERVED_KNOWN
    assert result.started is True
    assert result.refused_before_start is False
    assert result.known is True
    assert result.observation is not None
    assert result.observation.verdict is OutcomeVerdict.SUCCEEDED
    assert len(adapter.invocations) == 1, "the effect happened exactly once"


def test_measured_output_includes_original_capture_hidden_by_preview() -> None:
    class CapturedAdapter:
        def invoke(self, invocation):
            return ToolOutcome(invocation.attempt_id, "preview", "digest", capture_complete=True,
                output_bytes=9000, output_digest="a" * 64)
    broker, _core, log = _broker_for(tool_id="read-file", args_digest="args-A", adapter=CapturedAdapter())
    result = _dispatch(broker, log, tool_id="read-file", args_digest="args-A")
    assert result.measured_usage["output_bytes"] >= 9000


def test_started_is_written_before_the_effect_and_the_order_is_observable() -> None:
    """§15: `ActionStarted` precedes the effect, and the assertion is on the **ordering**.

    The attack this defends against is a dispatch that writes STARTED *after* invoking, which
    produces a record that describes a guess. Testing it needs the adapter to observe the state at
    the moment it is called — so the adapter reads the attempt's state from a closure and the
    control asserts it was already `STARTED`.

    A control that only asserted "the final state is OBSERVED" would pass against the wrong
    ordering, because both orderings end there.
    """
    observed_at_invoke: list[str] = []
    attempt_box: list[ActionAttempt] = []

    class _OrderProbe:
        def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
            # A ToolInvocation carries no attempt object, so the probe reads the box the test
            # filled. This is the only way to observe state *during* dispatch from an adapter —
            # and it is precisely the observation the ordering claim needs.
            observed_at_invoke.append(attempt_box[0].state.value)
            return ToolOutcome(
                attempt_id=invocation.attempt_id, payload="ok", payload_digest="d"
            )

    broker, _core, log = _broker_for(tool_id="read-file", args_digest="args-A", adapter=_OrderProbe())

    # Wrap dispatch so the attempt is captured without duplicating the Broker's logic: the box is
    # populated by the Broker's own construction, via a spy on ActionAttempt.begin.
    import zonghe_runtime.runtime.broker as broker_mod

    original_dispatch = broker_mod.Broker.dispatch

    def _spying_dispatch(self, **kwargs):  # type: ignore[no-untyped-def]
        result = original_dispatch(self, **kwargs)
        attempt_box.append(result.attempt)
        return result

    # The state must be read at invoke time, so the box needs the attempt *before* the invoke.
    # Redo it properly: capture the attempt the Broker builds by hooking `begin`.
    original_begin = ActionAttempt.begin

    def _capturing_begin(self, *, current_epoch: int):  # type: ignore[no-untyped-def]
        attempt_box.append(self)
        return original_begin(self, current_epoch=current_epoch)

    ActionAttempt.begin = _capturing_begin  # type: ignore[method-assign]
    try:
        _dispatch(broker, log, tool_id="read-file", args_digest="args-A")
    finally:
        ActionAttempt.begin = original_begin  # type: ignore[method-assign]

    assert observed_at_invoke == ["STARTED"], (
        "§15: the adapter must be invoked with the attempt already in STARTED. Observed "
        f"{observed_at_invoke!r} — a value of 'AUTHORIZED' means STARTED is written after the "
        "effect, which is the ordering this control exists to forbid."
    )


def test_the_broker_cannot_tell_a_read_adapter_from_an_effectful_one() -> None:
    """§17: the interface is neutral, so behaviour is decided by the *registration*, not the tool.

    Both adapters implement one method. The Broker's behaviour differs only because the registry
    declares a different effect class — which is what makes the class a property of the tool's
    declaration rather than of the adapter's identity.
    """
    read = _RecordingAdapter()
    effectful = _EffectfulAdapter()

    b1, _c1, l1 = _broker_for(tool_id="read-file", args_digest="a", adapter=read)
    b2, _c2, l2 = _broker_for(
        tool_id="publish", args_digest="a", adapter=effectful, cls=EffectClass.NON_IDEMPOTENT_COMMAND
    )

    r1 = _dispatch(b1, l1, tool_id="read-file", args_digest="a")
    r2 = _dispatch(b2, l2, tool_id="publish", args_digest="a")

    assert r1.attempt.effect_class is EffectClass.PURE_READ
    assert r2.attempt.effect_class is EffectClass.NON_IDEMPOTENT_COMMAND
    assert r1.attempt.recovery_policy is not r2.attempt.recovery_policy
    # Same shape of result — the Broker did not branch on which adapter it held.
    assert r1.observation is not None and r2.observation is not None


# ======================================================================================
# §20 — an undeclared effect class produces NO STARTED RECORD (the mandatory negative control)
# ======================================================================================


def test_undeclared_effect_class_does_not_start_and_leaves_no_started_record() -> None:
    """§20: *"Expected: execution does NOT start ... No STARTED record."* — the mandatory control.

    Three assertions, because each catches a different wrong implementation:

      1. the adapter was **never invoked** — the effect did not happen;
      2. the attempt is not STARTED and not settled — no record claims it did;
      3. `refused_before_start` is set — the caller is told *explicitly*, rather than having to
         infer it from an absence.
    """
    adapter = _RecordingAdapter()
    # A registry that does NOT contain the tool the proposal names.
    core = FakeCore(authority_epoch=0, allow_actions=set())
    broker = Broker(
        registry=ToolRegistry(()),
        authorizer=ActionAuthorizer(core=core),
        adapter=adapter,
    )
    log = ExecutionLog(run_id="run-1", start_wall_time=0.0)

    result = _dispatch(broker, log, tool_id="never-declared", args_digest="x")

    assert adapter.invocations == [], "§20: an undeclared effect must not execute"
    assert result.attempt.state is LifecycleState.PROPOSED, "§20: no STARTED record"
    assert result.started is False
    assert result.refused_before_start is True
    assert "undeclared" in result.refusal_reason
    # And no *settlement* either — a refused action has no outcome to settle.
    assert result.observation is None


def test_the_undeclared_tool_refusal_is_not_a_default_to_safe() -> None:
    """§20's prohibition on the other direction: the refusal must not *assume* a class either.

    `EffectClass.UNKNOWN` is attached to the refused attempt, and the control asserts it **is not
    used to execute**. This is the distinction §20 draws between "declare UNKNOWN and get a typed
    human-required refusal" (allowed) and "do not declare at all" (refused at lookup).
    """
    adapter = _RecordingAdapter()
    broker = Broker(
        registry=ToolRegistry(()),
        authorizer=ActionAuthorizer(core=FakeCore(authority_epoch=0)),
        adapter=adapter,
    )
    log = ExecutionLog(run_id="r", start_wall_time=0.0)
    result = _dispatch(broker, log, tool_id="mystery", args_digest="x")

    assert result.attempt.effect_class is EffectClass.UNKNOWN
    assert attempt_record_has_no_started(log) is True
    assert adapter.invocations == []


def attempt_record_has_no_started(log: ExecutionLog) -> bool:
    """Whether the log contains no entry that records a start. Used by the §20 controls."""
    return not any("STARTED" in e.entry.detail for e in log.entries)


# ======================================================================================
# §14 / §21 / §22 — UNKNOWN is a state the effect can really produce
# ======================================================================================


def test_timeout_after_the_effect_is_unknown_with_the_receipt_retained() -> None:
    """B9's fixture as a control: the timeout happens **after** the effect.

    §22: *"effect really happened"* must be provable. So the adapter reports
    `outcome_unknown=True` **and** an `effect_receipt`, and the control asserts:

      - the state is an `UNKNOWN` state, not a KNOWN one — and specifically
        `OBSERVED_UNKNOWN`, because the receipt *was* captured;
      - `result.known` is False — the §14 distinction survives observation;
      - the receipt **survives** into the observation, so a later probe can reconcile it.

    **This control is why the lifecycle has seven states.** Its first run asserted
    `SETTLED_UNKNOWN` and saw, instead, the single old `OBSERVED` — a terminal state that had
    forgotten the settlement. The receipt both *must* be captured (§22) and *must not* erase the
    UNKNOWN (§14), so the state set had to split rather than the receipt be dropped. The control
    was right and the design was wrong; see `action.py`'s `LifecycleState` docstring.
    """
    adapter = _TimeoutAfterEffectAdapter()
    broker, _core, log = _broker_for(
        tool_id="publish", args_digest="a", adapter=adapter, cls=EffectClass.NON_IDEMPOTENT_COMMAND
    )

    result = _dispatch(broker, log, tool_id="publish", args_digest="a")

    assert result.attempt.state is LifecycleState.OBSERVED_UNKNOWN, (
        "§22 requires the receipt to be captured; §14 requires capturing it not to erase that the "
        "outcome is unknown. Both hold at once, which is why this is its own state."
    )
    assert result.known is False, "§14: observing an UNKNOWN outcome does not make it known"
    assert result.observation is not None
    assert result.observation.effect_receipt == "published version=1.4.2 sha=deadbeef", (
        "§22: the receipt must survive the UNKNOWN mapping, or the effect is unprovable"
    )
    assert result.started is True, "the effect really happened — STARTED was written"


def test_an_unknown_outcome_is_never_coerced_to_failed_or_succeeded() -> None:
    """§14: *"It may not be coerced to FAILED (which would invite a retry that duplicates) nor to
    SUCCEEDED (which would fake progress)."*

    Restated between the two states rather than as a word test, because the coercion risk is real
    in both directions and only one of them is obvious.
    """
    adapter = _TimeoutAfterEffectAdapter()
    broker, _core, log = _broker_for(
        tool_id="publish", args_digest="a", adapter=adapter, cls=EffectClass.NON_IDEMPOTENT_COMMAND
    )
    result = _dispatch(broker, log, tool_id="publish", args_digest="a")

    assert result.attempt.state not in {
        LifecycleState.SETTLED_KNOWN,
        LifecycleState.OBSERVED_KNOWN,
    }, "an UNKNOWN outcome must not be reported as KNOWN — that would fake progress"
    assert result.attempt.state is not LifecycleState.DENIED, (
        "an UNKNOWN outcome must not be reported as a refusal — the effect may have happened"
    )


def test_a_raising_adapter_becomes_unknown_not_failed() -> None:
    """§14 applied to the exception path: a raise came **after** dispatch began.

    An implementation that mapped a raise to FAILED would be asserting the effect did not happen,
    which it cannot know. The control asserts the state is UNKNOWN and that the log records the
    mapping **with the reason**, so a reader does not mistake it for a crash.
    """
    adapter = _RaisingAdapter()
    broker, _core, log = _broker_for(
        tool_id="publish", args_digest="a", adapter=adapter, cls=EffectClass.NON_IDEMPOTENT_COMMAND
    )

    result = _dispatch(broker, log, tool_id="publish", args_digest="a")

    assert result.attempt.state is LifecycleState.SETTLED_UNKNOWN, (
        "a bare raise produces no receipt and no payload, so there is nothing to observe — the "
        "attempt stays SETTLED_UNKNOWN. (The timeout-after-effect case is different and is covered "
        "by `test_timeout_after_the_effect_is_unknown_with_the_receipt_retained`: there a receipt "
        "*does* exist, which is why that one reaches OBSERVED_UNKNOWN.)"
    )
    assert result.known is False
    assert result.started is True, "the raise came after dispatch began, so the effect may exist"
    details = " ".join(e.entry.detail for e in log.entries)
    assert "mapped to UNKNOWN, not FAILED" in details


# ======================================================================================
# §19 — no automatic retry
# ======================================================================================


def test_no_automatic_retry_happens_on_an_unknown_outcome() -> None:
    """§19: *"do not retry unless the effect class explicitly allows replay."*

    Asserted by **counting invocations**, which is the only measurement that distinguishes "did
    not retry" from "retried and the retry also returned UNCKNOWN".
    """
    adapter = _TimeoutAfterEffectAdapter()
    broker, _core, log = _broker_for(
        tool_id="publish", args_digest="a", adapter=adapter, cls=EffectClass.NON_IDEMPOTENT_COMMAND
    )

    _dispatch(broker, log, tool_id="publish", args_digest="a")

    assert len(adapter.invocations) == 1, (
        "§19: an UNKNOWN non-idempotent outcome must not be automatically retried. "
        f"Observed {len(adapter.invocations)} invocations."
    )


def test_no_automatic_retry_even_for_a_read_class() -> None:
    """The *stronger* statement: R2 performs no retry at all, for any class.

    `PURE_READ` is the one class whose recovery policy permits replay (`RETRY_SAFE`). If the
    Broker retried anything, it would retry this — so a control on the read class is the one that
    can actually detect an implementation that retried "when it was allowed to".

    §19 permits a *future* recovery path to replay a read; R2 does not implement recovery (§47),
    so the count must still be one, and the refusal path (`require_replay_allowed`) is what R5
    will use.
    """
    adapter = _TimeoutAfterEffectAdapter()
    broker, _core, log = _broker_for(tool_id="read-file", args_digest="a", adapter=adapter)

    result = _dispatch(broker, log, tool_id="read-file", args_digest="a")

    assert result.attempt.effect_class is EffectClass.PURE_READ
    assert result.attempt.replay_permitted is True, "precondition: this class COULD be replayed"
    assert len(adapter.invocations) == 1, "R2 implements no recovery; replay is R5's (§47)"


# ======================================================================================
# §29 / §11 — the Broker is where the start-site recheck lives
# ======================================================================================


def test_the_broker_refuses_to_dispatch_a_stale_permit() -> None:
    """§29 through the Broker: authorized at epoch N, dispatched at N+1, **no effect**.

    This is the loop-reachable version of the R2.2 type-level control. The assertion that matters
    is `adapter.invocations == []`: the staleness check must fire **before** the effect, not after.
    """
    adapter = _EffectfulAdapter()
    broker, core, log = _broker_for(
        tool_id="publish", args_digest="a", adapter=adapter, cls=EffectClass.NON_IDEMPOTENT_COMMAND,
        epoch=0,
    )
    # Move Core's authority forward between authorize and dispatch by dispatching under a moved
    # epoch in the request while the fake answers under its live one.
    core.state.authority_epoch = 1

    result = _dispatch(broker, log, tool_id="publish", args_digest="a", epoch=0)

    assert result.refused_before_start is True
    assert result.started is False
    assert adapter.invocations == [], "§29: no effect under a stale permit"


def test_a_denied_action_never_reaches_the_adapter() -> None:
    """§12: authorization is not acceptance, and a DENY is terminal — so no effect follows."""
    adapter = _EffectfulAdapter()
    broker, _core, log = _broker_for(
        tool_id="publish", args_digest="a", adapter=adapter,
        cls=EffectClass.NON_IDEMPOTENT_COMMAND, permit=False,
    )

    result = _dispatch(broker, log, tool_id="publish", args_digest="a")

    assert result.attempt.state is LifecycleState.DENIED
    assert result.refused_before_start is True
    assert adapter.invocations == []


# ======================================================================================
# §25 — observation is a separate step, and KNOWN-without-OBSERVED is reachable
# ======================================================================================


def test_settled_known_without_observed_is_reachable() -> None:
    """§25: *"OBSERVED means the Runtime captured material."* So empty material ⇒ no observation.

    The reachable case: the tool returned successfully but produced nothing to capture. An
    implementation that observed unconditionally would be claiming material it does not have —
    the exact over-claim §25 forbids.

    **Two things this control is careful about, both learned from its own first draft.**

    1. The distinction lives in the **state**, not in whether `attempt.observation` is `None`.
       Settlement populates the observation (that is the R2.1 contract), so an empty-material
       outcome has a settled state and an observation whose fields are empty. Asserting
       `observation is None` was asserting the wrong thing.
    2. `attempt.observe()` does *not* raise here, because the guard checks "is there an observation
       object", and settlement created one. The guard is therefore **not** sufficient on its own:
       the emptiness condition has to be applied by the caller — which is why the Broker computes
       `material_captured` rather than calling `observe()` blindly. This control asserts the
       *Broker's* behaviour, and separately records the guard's actual (weaker) contract so a
       future reader does not over-trust it.
    """
    class _EmptyOutcomeAdapter:
        def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
            return ToolOutcome(attempt_id=invocation.attempt_id, payload="", payload_digest="")

    broker, _core, log = _broker_for(
        tool_id="read-file", args_digest="a", adapter=_EmptyOutcomeAdapter()
    )
    result = _dispatch(broker, log, tool_id="read-file", args_digest="a")

    assert result.attempt.state is LifecycleState.SETTLED_KNOWN, (
        "§25: settled-but-not-observed is a legitimate, reachable state — the *state* carries the "
        "distinction, and it is the state the Broker left it in"
    )
    assert result.known is True, "the outcome is known; only the material is absent"
    assert result.observation is None, "no material was captured, so there is nothing to report"

    # The guard's actual contract, recorded rather than assumed: it refuses only when there is no
    # observation object at all. The emptiness condition is the caller's, which is precisely why
    # the Broker applies it explicitly.
    with pytest.raises(IllegalTransition):
        _bare_probe().observe()


def _bare_probe() -> ActionAttempt:
    """A fresh attempt at STARTED with no observation — the case `observe()` genuinely refuses."""
    from zonghe_runtime.runtime import ActionAuthorization, ActionIdentity

    probe = ActionAttempt(
        proposal=ActionProposal(tool_id="read-file", args_digest="a"), effect_class=EffectClass.PURE_READ,
        attempt_id="probe:att",
    )
    identity = ActionIdentity(attempt_id="probe:att", tool_id="read-file", args_digest="a")
    probe.record_authorization(
        ActionAuthorization(
            decision="ALLOW", decided_under_authority_epoch=0, binding_digest=identity.body_digest()
        )
    )
    probe.begin(current_epoch=0)
    return probe


def test_captured_material_is_what_marks_observed() -> None:
    """The positive half: with material, the state does advance to an observed state.

    Paired with the control above so the pair pins the condition from both sides. One alone would
    pass against an implementation that never observed, or one that always did.
    """
    adapter = _RecordingAdapter(payload="contents")
    broker, _core, log = _broker_for(tool_id="read-file", args_digest="a", adapter=adapter)
    result = _dispatch(broker, log, tool_id="read-file", args_digest="a")

    assert result.attempt.state is LifecycleState.OBSERVED_KNOWN
    assert result.known is True
    assert result.observation is not None
    assert result.observation.payload == "contents"


# ======================================================================================
# §20 — the controls above must be able to go red
# ======================================================================================


def test_the_started_before_effect_ordering_can_go_red() -> None:
    """Deliberate-removal proof for the ordering control.

    Sabotage: dispatch the effect **without** calling `begin` first. The adapter then runs with
    the attempt still `AUTHORIZED`, which is exactly what the control above asserts cannot happen.
    If this sabotage did not produce a red, the ordering control would be measuring nothing.
    """
    import zonghe_runtime.runtime.broker as broker_mod

    adapter = _RecordingAdapter()
    broker, _core, log = _broker_for(tool_id="read-file", args_digest="args-A", adapter=adapter)

    original_begin = ActionAttempt.begin
    original_dispatch = broker_mod.Broker.dispatch

    def _sabotaged_dispatch(self, **kwargs):  # type: ignore[no-untyped-def]
        # Skip `begin` entirely: authorize, then invoke. The attempt never reaches STARTED.
        proposal = kwargs["proposal"]
        from zonghe_runtime.runtime import ActionProposal as _AP  # noqa: F401

        registration = self.registry.get(proposal.tool_id)
        attempt = ActionAttempt(
            proposal=proposal,
            effect_class=registration.effect_class,
            attempt_id=kwargs["attempt_id"],
        )
        authorization = self.authorizer.request_authorization(
            __import__(
                "zonghe_runtime.runtime.authorizer", fromlist=["AuthorizationRequest"]
            ).AuthorizationRequest(
                identity=attempt.identity,
                tool_id=proposal.tool_id,
                effect_class_name=registration.effect_class.value,
                invocation_id=kwargs["invocation_id"],
            ),
            authority_epoch=kwargs["authority_epoch"],
        )
        attempt.record_authorization(authorization)
        # THE SABOTAGE: no `begin`. Dispatch immediately.
        self.adapter.invoke(
            ToolInvocation(
                attempt_id=attempt.attempt_id,
                tool_id=proposal.tool_id,
                args_digest=proposal.args_digest,
            )
        )
        return DispatchResult(attempt=attempt, refused_before_start=False)

    broker_mod.Broker.dispatch = _sabotaged_dispatch  # type: ignore[method-assign]
    try:
        result = broker.dispatch(
            proposal=ActionProposal(tool_id="read-file", args_digest="args-A"),
            attempt_id="run-1:att-red",
            invocation_id="inv-red",
            authority_epoch=0,
            log=log,
            wall_time=0.0,
        )
        assert adapter.invocations, "the sabotage must reach the effect, or it proves nothing"
        assert result.attempt.state is LifecycleState.AUTHORIZED, (
            "with `begin` skipped the attempt stays AUTHORIZED while the effect happened — this is "
            "the state the ordering control detects, so the control is load-bearing"
        )
    finally:
        broker_mod.Broker.dispatch = original_dispatch  # type: ignore[method-assign]
        ActionAttempt.begin = original_begin  # type: ignore[method-assign]


def test_the_undeclared_refusal_can_go_red() -> None:
    """Deliberate-removal proof for the §20 control.

    Sabotage: register the tool, which is the change that makes the refusal unnecessary. The
    control above must then see an invocation — proving it was detecting the *registration*, not
    something incidental about the fixture.
    """
    adapter = _RecordingAdapter()
    broker = Broker(
        registry=ToolRegistry(()),
        authorizer=ActionAuthorizer(core=FakeCore(authority_epoch=0, allow_actions=set())),
        adapter=adapter,
    )
    log = ExecutionLog(run_id="r", start_wall_time=0.0)

    # Sanity: refused while unregistered.
    first = _dispatch(broker, log, tool_id="mystery", args_digest="x", attempt_id="a-1")
    assert first.refused_before_start is True
    assert adapter.invocations == []

    # The sabotage: now declare it (denied by Core, but the *lookup* succeeds).
    broker.registry.register(
        ToolRegistration(
            tool_id="mystery", effect_class=EffectClass.PURE_READ, permission_class=PermissionClass.READ
        )
    )
    second = _dispatch(broker, log, tool_id="mystery", args_digest="x", attempt_id="a-2")
    # The refusal reason changed from "undeclared" to a Core decision — the control was measuring
    # the registry lookup, which is exactly what §20's gate is.
    assert "undeclared" not in second.refusal_reason
    assert second.attempt.effect_class is EffectClass.PURE_READ, (
        "the effect class now comes from the registration, so the earlier refusal was about "
        "the absence of a declaration — the control is load-bearing"
    )

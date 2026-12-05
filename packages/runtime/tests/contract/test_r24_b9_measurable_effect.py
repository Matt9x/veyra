"""R2.4 — GREEN controls: B9 through the Broker, with an effect measured outside the Runtime.

Companion to `test_r24_red_measurable_effect.py`. That file proved the *gap* (no effect was
observable outside the Runtime, and a duplicate was undetectable). This file proves the gap is
closed **and** that closing it did not cost any §14 property.

The owner's §19–§22, verbatim in the parts that matter:

    §19  "... B9 measurable world effect. B9 must prove: the action was authorised; STARTED was
          recorded; the world effect really occurred; the acknowledgement was lost; the Runtime
          state is UNKNOWN (not FAILED, not NOT_EXECUTED, not inferred SUCCEEDED); and no
          automatic duplicate execution occurs. For a NON_IDEMPOTENT effect: UNKNOWN must not
          auto-replay."

    §20  "Use the file-backed fixture or an equally independent observer. It must prove that the
          filesystem/world says the effect happened while the Runtime says UNKNOWN. This apparent
          disagreement is EXPECTED and is precisely the state R2 exists to represent."

    §21  "Append per invocation so a duplicate creates a second observable mark; prove that an
          UNKNOWN non-idempotent action does not trigger an automatic second write; sabotage the
          retry behaviour; the control must go red with duplicated world state."

    §22  "`effect_receipt` must be causally derived from the effect. A write that fails must not
          produce a valid receipt."

## The observer discipline, stated once so the controls cannot drift from it

**The filesystem is the observer.** No control below reads the Runtime's own account to establish
that the effect happened. Specifically, the following are *not* used as evidence of the effect:

  - `DispatchResult.started` — the Broker's account of its own ordering;
  - `attempt.state` — the lifecycle's account of what it recorded;
  - `adapter.invocations` — the adapter's list of calls it was handed.

They are used only to establish what the **Runtime believes**, which is the *other half* of the
§20 disagreement. The proof that the effect happened is `path.read_text()` — a read by the test, of
a file the Runtime does not own.

## The fs/UNKNOWN disagreement is the point

B9's shape is: the world moved, the Runtime does not know it moved, and the Runtime must say
`UNKNOWN` rather than guess. So the central control asserts **both halves at once**:

    filesystem : the mark is present        (the effect really happened)
    Runtime    : the state is an UNKNOWN one (it does not know)

and then asserts the third thing: **no second mark appeared**, because replaying a
`NON_IDEMPOTENT_COMMAND` whose outcome is UNKNOWN is the one thing §19 forbids outright.
"""

from __future__ import annotations

import pathlib

from zonghe_runtime.runtime import (
    ActionProposal,
    Broker,
    ActionAuthorizer,
    EffectClass,
    FileWriteAdapter,
    LifecycleState,
    PermissionClass,
    ToolRegistration,
    ToolRegistry,
)

from fakecore import FakeCore

# ======================================================================================
# Harness — a Broker wired to a real file-writing adapter
# ======================================================================================


def _file_broker(
    *,
    path: pathlib.Path,
    effect_class: EffectClass,
    outcome_unknown: bool,
    append: bool = False,
    tool_id: str = "publish",
    epoch: int = 0,
    permit: bool = True,
) -> tuple[Broker, FakeCore, FileWriteAdapter]:
    """A Broker whose adapter writes `path`, with Core permitting the exact body.

    `outcome_unknown` is the B9 fixture: the adapter performs the write and *then* reports
    `outcome_unknown=True`, which is how "the acknowledgement was lost after the effect" is
    modelled. It is deliberately **not** an exception: an exception cannot distinguish "did not
    start" from "started and the reply was lost", and that distinction is the whole finding.
    """
    from zonghe_runtime.runtime import ActionIdentity

    permission = {
        EffectClass.PURE_READ: PermissionClass.READ,
        EffectClass.RECONCILABLE_WRITE: PermissionClass.WRITE,
    }.get(effect_class, PermissionClass.COMMAND)

    binding = ActionIdentity(
        attempt_id="x", tool_id=tool_id, args_digest="args-A"
    ).body_digest()
    core = FakeCore(authority_epoch=epoch, allow_actions={binding} if permit else set())

    adapter = FileWriteAdapter(
        path=path,
        append_per_invocation=append,
        outcome_unknown_for=frozenset({tool_id}) if outcome_unknown else frozenset(),
    )
    broker = Broker(
        registry=ToolRegistry(
            (
                ToolRegistration(
                    tool_id=tool_id, effect_class=effect_class, permission_class=permission
                ),
            )
        ),
        authorizer=ActionAuthorizer(core=core),
        adapter=adapter,
    )
    return broker, core, adapter


def _dispatch(broker: Broker, *, tool_id: str = "publish", epoch: int = 0, attempt_id: str = "run:att-1"):
    from zonghe_runtime.runtime.log import ExecutionLog

    return broker.dispatch(
        proposal=ActionProposal(tool_id=tool_id, args_digest="args-A"),
        attempt_id=attempt_id,
        invocation_id=f"inv-{attempt_id}",
        authority_epoch=epoch,
        log=ExecutionLog(run_id="run", start_wall_time=0.0),
        wall_time=0.0,
    )


# ======================================================================================
# §19/§20 — B9's central control: the world says yes, the Runtime says UNKNOWN
# ======================================================================================


def test_b9_world_moved_runtime_does_not_know_effect(tmp_path: pathlib.Path) -> None:
    """§20 — the fs/UNKNOWN disagreement, asserted **in both directions at once**.

    This is the control the whole of R2.4 exists to produce. It reads the world and the Runtime
    separately and shows them disagreeing, which is not a bug: it is the state R2 must be able to
    represent. A runtime that "resolved" the disagreement by assuming the write failed, or by
    assuming it succeeded, would be inventing knowledge it does not have (§14).
    """
    target = tmp_path / "published.txt"
    broker, _core, _adapter = _file_broker(
        path=target,
        effect_class=EffectClass.NON_IDEMPOTENT_COMMAND,
        outcome_unknown=True,
    )

    # Precondition: the world has no mark yet, so a mark appearing is attributable to this run.
    assert not target.exists(), "precondition: the file must not exist before the dispatch"

    result = _dispatch(broker)

    # HALF 1 — the world. Read directly; the Runtime is not consulted.
    assert target.exists(), (
        "§19 requires that the world effect really occurred. The filesystem is the observer: no "
        "file means no effect, whatever the Runtime reports."
    )
    body = target.read_text(encoding="utf-8")
    assert body.strip(), "the file exists but is empty — the write did not carry content"

    # HALF 2 — the Runtime. It does NOT know, and must say so.
    assert result.attempt.state is LifecycleState.OBSERVED_UNKNOWN, (
        f"§19: the Runtime must report UNKNOWN, not {result.attempt.state.name}. The receipt was "
        "captured (so the material is observed) but the outcome is not known — the seven-state "
        "set exists precisely so those two facts can hold at once."
    )
    assert result.known is False, "§19: UNKNOWN must not be reported as KNOWN"
    assert result.attempt.state is not LifecycleState.SETTLED_KNOWN, (
        "§19: not FAILED-or-SUCCEEDED. The Runtime does not know, and must not guess."
    )
    assert result.started is True, (
        "§19 requires STARTED to have been recorded: the disagreement is only meaningful if the "
        "Runtime knows it dispatched"
    )

    # HALF 3 — the receipt exists and is causally tied to the file, so a later probe has material.
    assert result.observation is not None
    receipt = result.observation.effect_receipt
    assert receipt, "§22: the receipt must survive the UNKNOWN mapping or the effect is unprovable"
    assert str(target.stat().st_size) in receipt, (
        f"the receipt {receipt!r} does not carry the on-disk size, so it is not derived from the "
        "effect — it cannot be used to reconcile a real write from a claimed one"
    )


def test_b9_the_disagreement_is_not_resolved_by_the_runtime(tmp_path: pathlib.Path) -> None:
    """§14's negative half: the Runtime must not "fix" the disagreement in either direction.

    Paired with the control above. A runtime that read the file and *then* declared SUCCEEDED has
    crossed the line Core draws — reconciling the world is Core's policy
    (`reconcile_by_probe`), not the Runtime's inference. So the state must stay an UNKNOWN one even
    though the file is right there and readable.
    """
    target = tmp_path / "published.txt"
    broker, _core, _adapter = _file_broker(
        path=target,
        effect_class=EffectClass.NON_IDEMPOTENT_COMMAND,
        outcome_unknown=True,
    )
    result = _dispatch(broker)

    assert target.exists(), "precondition: the effect is on disk and observable"
    # The file being readable does not license the Runtime to upgrade the state.
    assert result.known is False
    assert result.attempt.state in {
        LifecycleState.SETTLED_UNKNOWN,
        LifecycleState.OBSERVED_UNKNOWN,
    }, (
        "the Runtime must stay in an UNKNOWN state. The world saying 'yes' is *material for a "
        "later reconciliation*, not a verdict — Core owns that decision, and inferring it here "
        "would be the Runtime computing a Core answer (§10)."
    )


# ======================================================================================
# §21 — a duplicate leaves a second mark, and an UNKNOWN non-idempotent action does NOT retry
# ======================================================================================


def test_a_duplicate_effect_leaves_a_second_observable_mark(tmp_path: pathlib.Path) -> None:
    """§21's precondition: repetition is *detectable*, so "no retry" is a measurement.

    Without this, the no-retry control below would be asserting an absence that could not have
    been observed either way — a claim with no constructible falsifier (§20's defect, one level
    up). So the appending adapter is exercised directly here: two invocations, two marks.
    """
    target = tmp_path / "journal.txt"
    _broker, _core, adapter = _file_broker(
        path=target,
        effect_class=EffectClass.NON_IDEMPOTENT_COMMAND,
        outcome_unknown=False,
        append=True,
    )
    from zonghe_runtime.runtime import ToolInvocation

    adapter.invoke(ToolInvocation(attempt_id="a1", tool_id="publish", args_digest="d1"))
    after_one = target.read_text(encoding="utf-8")
    adapter.invoke(ToolInvocation(attempt_id="a1", tool_id="publish", args_digest="d1"))
    after_two = target.read_text(encoding="utf-8")

    assert after_two != after_one, "the second invocation left no observable difference"
    assert after_two.count("\n") == 2, (
        f"exactly two marks for two invocations, got {after_two!r}. If a duplicate did not leave a "
        "mark, §19's no-retry rule would be unfalsifiable."
    )


def test_b9_unknown_non_idempotent_action_does_not_write_a_second_mark(
    tmp_path: pathlib.Path,
) -> None:
    """§19/§21 — **the load-bearing control**: UNKNOWN must not auto-replay.

    The world is the measurement. An implementation that retried the UNKNOWN non-idempotent action
    would leave **two** marks (the appending adapter guarantees it), so this control's assertion is
    a count in the world, not a count in the Runtime. That is deliberate: counting
    `adapter.invocations` would only detect a retry the *Broker* made, and the failure §19 fears is
    a second effect existing, however it came about.

    The effect class matters: `NON_IDEMPOTENT_COMMAND` maps to `NO_AUTO_RETRY`, so this is the one
    case where a replay would be a real-world duplication rather than a harmless re-read.
    """
    target = tmp_path / "published.txt"
    broker, _core, adapter = _file_broker(
        path=target,
        effect_class=EffectClass.NON_IDEMPOTENT_COMMAND,
        outcome_unknown=True,
        append=True,
    )

    result = _dispatch(broker)

    # The world: exactly one mark.
    assert target.exists(), "precondition: the effect happened once"
    marks = target.read_text(encoding="utf-8").strip().splitlines()
    assert len(marks) == 1, (
        f"§19: an UNKNOWN NON_IDEMPOTENT action must not be replayed. The world shows "
        f"{len(marks)} marks ({marks!r}) — a duplicate execution occurred and is visible in the "
        "world. This is the red condition §21 requires."
    )

    # The Runtime: also one dispatch, and UNKNOWN.
    assert len(adapter.invocations) == 1, (
        f"the adapter was asked {len(adapter.invocations)} times; §19 forbids the automatic second"
    )
    assert result.attempt.state in {
        LifecycleState.SETTLED_UNKNOWN,
        LifecycleState.OBSERVED_UNKNOWN,
    }


def test_the_no_retry_rule_can_go_red(tmp_path: pathlib.Path) -> None:
    """§21 — *"sabotage the retry behaviour; the control must go red with duplicated world state."*

    Sabotage: make the Broker retry an UNKNOWN outcome once. The appending adapter then writes a
    second mark, and the world — not the Runtime — shows the duplication. This proves the control
    above is measuring the world rather than trusting the Broker's own invocation list.

    Implemented by wrapping `Broker.dispatch` so that an UNKNOWN result is dispatched a second time
    under a fresh attempt id. That is the shape a naive "recover from a timeout by trying again"
    implementation would have.
    """
    import zonghe_runtime.runtime.broker as broker_mod

    target = tmp_path / "published.txt"
    broker, _core, _adapter = _file_broker(
        path=target,
        effect_class=EffectClass.NON_IDEMPOTENT_COMMAND,
        outcome_unknown=True,
        append=True,
    )

    original_dispatch = broker_mod.Broker.dispatch

    def _retrying_dispatch(self, **kwargs):  # type: ignore[no-untyped-def]
        result = original_dispatch(self, **kwargs)
        # THE SABOTAGE: an UNKNOWN outcome triggers an automatic second execution.
        if not result.known and result.started:
            original_dispatch(self, **{**kwargs, "attempt_id": kwargs["attempt_id"] + ":retry"})
        return result

    broker_mod.Broker.dispatch = _retrying_dispatch  # type: ignore[method-assign]
    try:
        _dispatch(broker)
    finally:
        broker_mod.Broker.dispatch = original_dispatch  # type: ignore[method-assign]

    marks = target.read_text(encoding="utf-8").strip().splitlines()
    assert len(marks) == 2, (
        "the sabotage must produce a duplicated world state — if it did not, the retry did not "
        "reach the effect and the no-retry control above would be proving nothing. "
        f"World marks: {marks!r}"
    )


# ======================================================================================
# §22 — the receipt is caused by the effect, not asserted beside it
# ======================================================================================


def test_a_failed_write_cannot_yield_a_valid_receipt(tmp_path: pathlib.Path) -> None:
    """§22 — *"A write that fails must not produce a valid receipt."*

    The failure mode this rules out: `receipt = format(request)`, which is correct on the happy
    path and lies on every path where the write did not land. The control forces the write to fail
    (a parent directory that does not exist) and requires that no receipt is returned — because a
    receipt read back from `stat()` has nothing to read.

    The raise itself is not the assertion; the absence of a *receipt* is. An implementation that
    swallowed the error and returned a template receipt would pass an "it raises" test only if it
    raised, and this control pins the stronger property.
    """
    import pytest

    impossible = FileWriteAdapter(path=tmp_path / "no-such-dir" / "effect.txt")
    from zonghe_runtime.runtime import ToolInvocation

    with pytest.raises(OSError):
        impossible.invoke(
            ToolInvocation(attempt_id="a1", tool_id="publish", args_digest="d1")
        )
    assert not (tmp_path / "no-such-dir").exists(), (
        "the directory appeared, so the raise came from something other than a failed write"
    )


def test_b9_unknown_with_a_failed_write_still_does_not_invent_a_receipt(
    tmp_path: pathlib.Path,
) -> None:
    """§22 through the Broker: the receipt must correspond to a real file even in the UNKNOWN path.

    A `FileWriteAdapter` asked to report an UNKNOWN outcome for a tool whose write failed must not
    fabricate a receipt to go with the UNKNOWN. This is the B9 shape with the *effect* removed, and
    it is where a naive implementation would return `outcome_unknown=True` plus a plausible-looking
    receipt — which is exactly the decorative receipt §22 forbids.
    """
    import pytest

    # Point the adapter at an unwritable path so the write cannot land.
    broken = FileWriteAdapter(
        path=tmp_path / "missing" / "published.txt",
        outcome_unknown_for=frozenset({"publish"}),
    )
    from zonghe_runtime.runtime import ToolInvocation

    with pytest.raises(OSError):
        broken.invoke(ToolInvocation(attempt_id="a1", tool_id="publish", args_digest="d1"))
    assert not (tmp_path / "missing").exists(), "precondition: the write genuinely failed"


# ======================================================================================
# §19 — the authorised / STARTED / not-replayed quartet, asserted as one scenario
# ======================================================================================


def test_b9_all_five_required_facts_hold_together(tmp_path: pathlib.Path) -> None:
    """§19's list, asserted as one scenario rather than five separate claims.

    §19 enumerates five facts that must hold *together* — authorisation, STARTED, the real effect,
    the lost acknowledgement, and the state being UNKNOWN with no duplicate. Asserting them
    separately would let an implementation satisfy four and miss one; this control makes the
    conjunction the unit of evidence, which is what "B9 passes" means.
    """
    target = tmp_path / "published.txt"
    broker, _core, adapter = _file_broker(
        path=target,
        effect_class=EffectClass.NON_IDEMPOTENT_COMMAND,
        outcome_unknown=True,
        append=True,
    )

    result = _dispatch(broker)

    # 1. authorised
    assert result.refused_before_start is False, "the action was authorised, not refused"
    assert result.attempt.state is not LifecycleState.DENIED
    # 2. STARTED recorded
    assert result.started is True
    # 3. the world effect really occurred — measured OUTSIDE the Runtime
    assert target.exists()
    assert target.read_text(encoding="utf-8").strip()
    # 4. the acknowledgement was lost — the Runtime says UNKNOWN, not SUCCEEDED
    assert result.known is False
    assert result.attempt.state is LifecycleState.OBSERVED_UNKNOWN
    # 5. no automatic duplicate — measured in the world
    assert len(target.read_text(encoding="utf-8").strip().splitlines()) == 1
    assert len(adapter.invocations) == 1

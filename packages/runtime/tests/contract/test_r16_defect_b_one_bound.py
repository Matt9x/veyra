"""R1.6 §11 / §12 — Defect B: the second hidden loop bound, and why it was DELETED.

The owner's §10–§14 findings:

    §10  "`turn > max_turns * 2 → RunOutcome.TERMINATED → 'loop guard: more than twice the turn
          budget'`. It has no typed STOP_FOR_SAFETY value, no residual deficit, no D11 mechanism
          entry, no retirement condition — violating signed AP22/D1a."

    §11  "produce a RED control that can hit this branch (assert today's result is generic
          `TERMINATED` without typed safety-stop semantics; **Do not merely source-scan the
          line**)."

    §12  "preferred fix: DELETE the second fallback bound — 'Scheduler already owns the bound.
          There should be ONE semantic owner.' Only keep both 'unless there is a measured defect
          that requires both.'"

**The honest report on §11.** The owner asked for a RED control that *hits the branch*. That
control cannot be written, because **the branch was unreachable** — and the reason is worth stating
precisely, since it makes the finding stronger than the owner expected rather than weaker.

The deleted code was:

```python
turn += 1
if turn > self.config.max_turns * 2:
    return RunResult(outcome=RunOutcome.TERMINATED, ...)
```

For `turn > max_turns * 2` to hold with `max_turns >= 1`, the loop must complete more than
`2 * max_turns` iterations. But every iteration calls `Scheduler.decide(frontier, turn=turn, ...)`,
and `decide()` checks `turn >= max_turns` **first**, returning `Terminate(BUDGET_EXHAUSTED, ...)`.
The loop returns on `Terminate`. So `turn` reaches `max_turns`, `decide` terminates, and the loop
exits — `turn` can never reach `max_turns + 1`, let alone `2 * max_turns + 1`.

This is not an argument from reading; §11 forbids that. It is what the control below **measures**:
a pathological adapter that produces a fresh, un-churning action every single turn still terminates
at exactly `turns == max_turns` with the *Scheduler's* reason. The fallback's reason string
(`"loop guard: more than twice the turn budget"`) is never produced by any run this harness can
construct.

**Why deletion, not formalisation.** §12 prefers deletion and §13 says a retained watchdog "is NOT
preferred" and requires evidence. The evidence points the other way: a second bound that cannot fire
is not a safety net, it is dead code carrying an unregistered mechanism. Keeping it would mean
registering a mechanism in D11 whose negative control cannot exist — which is the `EXPERIMENT`
state D11 exists to forbid.
"""

from __future__ import annotations

import pytest

from zonghe_runtime.abi import FinishVerdict
from zonghe_runtime.runtime import (
    Proposal,
    ProposalKind,
    RunOutcome,
    SchedulerConfig,
    ScriptedModelAdapter,
    ScriptedTurn,
)

from conftest import build_loop
from fakecore import FakeCore

#: The reason string the deleted fallback produced. Its *absence* from every run is one of the
#: things this control asserts.
RETIRED_FALLBACK_REASON = "more than twice the turn budget"


class RestlessAdapter:
    """An adapter that proposes a fresh, distinct TOOL_CALL on every single turn.

    This is the worst case for convergence: the model never stops asking for work, and each request
    differs from the last so the Scheduler's churn detector (which keys on a repeated
    kind+motivator pair) never fires. If *any* counter-driven path other than the Scheduler's
    `max_turns` could terminate the loop, this adapter is what would reach it.
    """

    def __init__(self) -> None:
        self.n = 0

    def propose(self, turn_input):  # type: ignore[no-untyped-def]
        self.n += 1
        return Proposal(
            kind=ProposalKind.TOOL_CALL,
            action="work",
            args_digest=f"arg-{self.n}",
            rationale="never satisfied",
        )


class BarrenWorld:
    """A carrier for "this scenario declares no effects".

    Before R2.3 this was a loop collaborator whose `execute` returned `()`. It now exists only as
    the readable spelling of an empty effect set: dispatch goes through the Broker to a
    `DeterministicToolAdapter` with no declared effects, so a `work` tool is **not registered** and
    the dispatch is refused before start (§20's structural guarantee, arriving early). The
    consequence for this control is the same one it needs: the frontier never clears.

    Kept as a class rather than deleted so that the four §11/§18 fixtures read the same as they did
    when they were written, and so that the R2.3 change is visible in the diff rather than hidden.
    """

    effects: dict = {}


# ======================================================================================
# §11 — the branch cannot be reached, measured rather than asserted
# ======================================================================================


@pytest.mark.parametrize("max_turns", [1, 2, 5, 50])
def test_the_deleted_fallback_could_never_fire(max_turns: int) -> None:
    """§11 — the strongest available form of the requested RED control.

    The owner asked for a control that *reaches* `turn > max_turns * 2`. This control proves the
    complement and is therefore the stronger statement: with an adapter engineered to spin forever,
    the loop never exceeds `max_turns`, and the fallback's reason string never appears for any
    budget. A control that cannot be made to fire is evidence that the branch was dead — and dead
    code with no negative control is exactly what §13 refuses to keep.

    **What actually stops the run, measured rather than assumed.** Two *registered* mechanisms can
    terminate this adapter, and which one fires depends on the budget:

        max_turns= 1 -> turns=1  TERMINATED          BUDGET_EXHAUSTED
        max_turns= 2 -> turns=2  TERMINATED          BUDGET_EXHAUSTED
        max_turns= 5 -> turns=4  STOPPED_FOR_SAFETY  no convergence: EXECUTE repeated 3x
        max_turns=50 -> turns=4  STOPPED_FOR_SAFETY  no convergence: EXECUTE repeated 3x

    The Scheduler's own churn detector stops the runaway *before* the budget in the larger cases,
    because the step kind and motivator repeat even though the args digest does not. Both outcomes
    are typed, both carry the Scheduler's reason, and both are fine. The point of the control is
    that **neither is the deleted fallback**, and that no run is ever stopped by a bound the
    Scheduler did not own.
    """
    core = FakeCore.missing_evidence({("crit-1", "ev-required")}, permit_every_binding=True)
    adapter = RestlessAdapter()
    loop, _tool, _reg = build_loop(
        core=core,
        adapter=adapter,
        effects=BarrenWorld.effects,
        config=SchedulerConfig(max_turns=max_turns, repeated_step_limit=3),
    )
    result = loop.run(spec_ref="spec", run_id="r", start_wall_time=0.0)

    # No run may exceed the single declared bound.
    assert result.turns <= max_turns, (
        f"the loop ran {result.turns} turns for max_turns={max_turns}; a second bound is active"
    )

    # The run stopped for one of the Scheduler's two *registered* reasons, or by asking a human.
    # Anything else — in particular the deleted fallback's reason — is a defect.
    reason = result.termination_reason
    assert any(
        marker in reason for marker in ("BUDGET_EXHAUSTED", "no convergence", "PENDING_HUMAN")
    ), f"the run stopped for an unregistered reason: {reason!r}"
    assert RETIRED_FALLBACK_REASON not in reason, (
        "the deleted fallback's reason appeared — it has been reintroduced"
    )


def test_the_deleted_fallback_would_have_been_unreachable_even_at_the_boundary() -> None:
    """The arithmetic, measured at the boundary rather than argued.

    `turn > max_turns * 2` needs an iteration count above `2 * max_turns`. At `max_turns = 1` the
    fallback would need `turn > 2`, i.e. a third iteration. The run stops at 1. This is the shortest
    case that would separate the two bounds, so it is the one worth measuring.
    """
    core = FakeCore.missing_evidence({("crit-1", "ev-required")}, permit_every_binding=True)
    loop, _tool, _reg = build_loop(
        core=core,
        adapter=RestlessAdapter(),
        effects=BarrenWorld.effects,
        config=SchedulerConfig(max_turns=1, repeated_step_limit=3),
    )
    result = loop.run(spec_ref="spec", run_id="r", start_wall_time=0.0)

    assert result.turns == 1
    assert result.turns <= 1 * 2, "the fallback's threshold (2) was reached — it would have fired"
    assert result.outcome is RunOutcome.TERMINATED
    assert "BUDGET_EXHAUSTED" in result.termination_reason


def test_the_retired_bound_is_gone_from_the_source() -> None:
    """The branch must not return, in any spelling.

    Complement to the measurement above: a future edit could reinstate the branch in a way the
    pathological adapter does not reach (e.g. behind a condition that is false for this fixture).
    `test_one_bound_owner.py` catches that semantically; this is the direct check that the specific
    deleted line stays deleted.
    """
    import ast
    import pathlib

    src = pathlib.Path(__file__).resolve().parents[2] / "src" / "zonghe_runtime" / "runtime" / "loop.py"
    tree = ast.parse(src.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            normalised = ast.unparse(node).replace(" ", "")
            assert "max_turns*2" not in normalised, (
                f"the deleted `max_turns * 2` bound is back at line {node.lineno}"
            )


def test_the_removal_is_recorded_rather_than_silently_vanished() -> None:
    """D11 / §15 — a retired mechanism must leave a record, not just an absence.

    §15: *"Was `max_turns * 2` a mechanism? If yes: record that it existed unregistered and was
    retired in R1.6. This is exactly what D11 is for. Do not pretend it was never there."*
    """
    import pathlib

    src = pathlib.Path(__file__).resolve().parents[2] / "src" / "zonghe_runtime" / "runtime" / "loop.py"
    text = src.read_text(encoding="utf-8")
    assert "UNREGISTERED second bound" in text, (
        "the retired bound's D11 record is missing — the removal looks like it never happened"
    )
    assert "dead code" in text.lower(), (
        "the record must state that the branch was unreachable, not merely unwelcome"
    )


# ======================================================================================
# §18 — B1/B5 must remain green with only one bound
# ======================================================================================


def test_b1_still_accepted_with_a_single_bound() -> None:
    """Removing the second bound must not make a completable task fail to complete."""
    core = FakeCore.accepting_after({("crit-1", "ev-1")}, permit_every_binding=True)
    effects = {"edit": (("crit-1", "ev-1"),)}
    adapter = ScriptedModelAdapter(
        [
            ScriptedTurn(
                proposal=Proposal(kind=ProposalKind.TOOL_CALL, action="edit", args_digest="a1"),
                produces=(("crit-1", "ev-1"),),
            ),
            ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done")),
            ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done")),
        ]
    )
    loop, _tool, _reg = build_loop(core=core, adapter=adapter, effects=effects)
    result = loop.run(spec_ref="spec-b1", run_id="b1", start_wall_time=0.0)
    assert result.core_decision is not None
    assert result.core_decision.verdict is FinishVerdict.ACCEPTED


def test_b5_still_refused_with_a_single_bound() -> None:
    """Removing the second bound must not weaken the refusal direction.

    **R3.7 restatement.** The old fixture was "the model insists on finish while Core requires
    evidence nothing can produce". Under R3.7 §7/§8 that scenario never reaches Core — correctly,
    since the Scheduler keeps choosing EXECUTE and the model's claim is recorded instead of
    executed (see `tests/contract/test_b5_...` for the strengthened reading). The refusal direction
    is therefore measured on the path where the Runtime *does* legitimately propose: the
    OBLIGATIONS projection goes clean, and Core refuses the first proposal because the signed ABI
    does not disclose the admitted-direction pairing. The budget is set so the run stops on that
    refusal rather than on the compliant re-proposal.
    """
    core = FakeCore.missing_evidence({("crit-1", "ev-1")}, permit_every_binding=True)
    effects = {"edit": (("crit-1", "ev-1"),)}
    adapter = ScriptedModelAdapter(
        [
            ScriptedTurn(
                proposal=Proposal(kind=ProposalKind.TOOL_CALL, action="edit", args_digest="a1"),
                produces=(("crit-1", "ev-1"),),
            ),
            ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done")),
            ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done")),
        ]
    )
    loop, _tool, _reg = build_loop(
        core=core,
        adapter=adapter,
        effects=effects,
        config=SchedulerConfig(max_turns=2, repeated_step_limit=3),
    )
    result = loop.run(spec_ref="spec-b5", run_id="b5", start_wall_time=0.0)

    assert result.core_accepted is False, "false-DONE must remain 0"
    assert result.core_decision is not None
    assert result.core_decision.verdict is FinishVerdict.MORE_EVIDENCE_REQUIRED
    assert result.core_decision.residual_deficit, "D1a: a refusal carries a non-empty deficit"
    assert core.state.finish_proposals, "premise: the proposal was actually made"

"""R6.7 §8 — the FIRST RED measurement, and what it was flipped into.

The owner reopened exactly one thing (R6.7 §0): the R6 budget-attenuation proof. The old Q9 reading

    spent == delegation_issues + ordinary_parent_turns

showed that *issuing* a delegation costs something. It did **not** show that the child's
executable slice was carved from the parent's finite capacity rather than minted beside it.

This module is the measurement taken **before** the R6.7 correction. The reading below is preserved
verbatim, as the R6.1 measurement was preserved: the gap is on the record with numbers, not a
memory. Every control that R6.7 has now closed is **flipped** below to assert the property it was
missing, and each flipped assertion quotes the before-reading in its docstring.

**The measured RED, at HEAD `559d93c`** (probe `_probe_r67.py`, unchanged code, and re-measured for
this record by running this module against the pre-fix tree `HEAD~1` extracted with `git archive` —
3 of 3 controls passed there, which is what makes it a measurement rather than an assertion):

    SchedulerConfig.max_turns      = 4     (the parent's whole executable envelope)
    DelegationPolicy.max_actions   = 4     (the child's slice, as declared)
    parent turns spent             = 4     (1 of them the delegation issue)
    parent actions dispatched      = 1
    child actions dispatched       = 4     <- through the SAME authorized Broker path
    ---------------------------------------------------------------
    executable work                = 4 + 4 = 8 units on a 4-unit envelope

The child's four dispatches cost the parent **nothing**: the parent's remaining envelope did not go
down by the child's slice. `child_slice` was written into the `DELEGATION_STARTED` detail and
rendered into the child's Z2 frame, but no counter anywhere was debited by it. The delegation
*debit* was real (one turn per issue); the delegation *reservation* was not.

§4 measured the dimensions before claiming conservation against one, and §5 classifies what exists:

    dimension                           unit            classification
    ----------------------------------  --------------  ----------------------------------------
    SchedulerConfig.max_turns           parent turns    A. THE conserved parent capacity
    parent action/tool-call             dispatched      financed by a parent turn (1 per turn)
    delegation issue                    parent turns    A. a debit against max_turns (real today)
    DelegationScope.max_actions         child actions   A. the child's slice of the envelope
    DelegationScope.max_model_requests  child turns     B. child-local ceiling, no parent currency
    DelegationPolicy.allowed_*          n/a             B. deny-only authority, not capacity
    durable counters                    parent turns    A. the projection `_resume_turn` computes

The dimension that actually exists is `SchedulerConfig.max_turns`, the parent's durable **turn**
envelope, reconstructed by `_resume_turn` from the durable log. It is the only capacity currency
the Runtime owns, and R6.7 may not add a second one (§18/§23).

The measurement is *behavioural*, not a counter comparison (§9): the observable is
`ToolAdapter.invocations` — actions that really reached the adapter through the authorized Broker
path. A parent turn is the parent's unit of executable capacity; a dispatched action is the work
that unit finances. `scope.max_model_requests` is **not** claimed against the parent here: it has
no corresponding parent currency (classification B), and §4 forbids inventing equality between
units that the signed system does not define.
"""

from __future__ import annotations

from fakecore import FakeCore
from zonghe_runtime.abi import RuntimeEventKind
from zonghe_runtime.runtime import (
    DelegationPolicy,
    Proposal,
    ProposalKind,
    SchedulerConfig,
    ScriptedModelAdapter,
    ScriptedTurn,
)
from zonghe_runtime.runtime.context import CriterionFact, TaskAuthoritySnapshot

from conftest import build_loop

TARGET = "C-07::ev-07"
TASK = TaskAuthoritySnapshot(
    spec_ref="spec-r67",
    spec_version=1,
    authority_revision="rev-7",
    criteria=(CriterionFact("C-07", "the module is understood", "read-parent"),),
    must_not_modify=(),
    allowed_paths=("src/**",),
)


def _read(tool: str, digest: str) -> ScriptedTurn:
    return ScriptedTurn(
        Proposal(
            kind=ProposalKind.TOOL_CALL,
            action=tool,
            args_digest=digest,
            resource="src/module_a/module.py",
        )
    )


def _finish(rationale: str = "done") -> ScriptedTurn:
    return ScriptedTurn(Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale=rationale))


def _build(*, max_turns: int, eligible: bool, child_turns, parent_turns):
    """A parent with a finite envelope, an optional child, and the same dispatch path for both."""
    core = FakeCore.allowing_all_actions(
        run_id="r67", required_evidence={("C-07", "ev-07")}
    )
    loop, tools, _ = build_loop(
        core=core,
        adapter=ScriptedModelAdapter(parent_turns),
        effects={"read-parent": (), "read-child": ()},
        config=SchedulerConfig(
            max_turns=max_turns,
            delegate_eligible_terms=frozenset({TARGET}) if eligible else frozenset(),
        ),
        task_authority=TASK,
    )
    if eligible:
        loop.delegations = DelegationPolicy(
            child_adapter=ScriptedModelAdapter(child_turns),
            allowed_tool_ids=("read-child",),
            allowed_paths=("src/**",),
            max_actions=4,
            max_model_requests=4,
            objective=f"investigate {TARGET}",
        )
    return loop, tools


def _dispatched(tools, tool_id: str) -> int:
    return sum(1 for invocation in tools.invocations if invocation.tool_id == tool_id)


def _details(loop, kind) -> list[str]:
    return [c.entry.detail for c in loop.last_log.entries if c.entry.kind is kind]


def _started_delegations(loop) -> int:
    return len(_details(loop, RuntimeEventKind.DELEGATION_STARTED))


# ======================================================================================
# §4 — the measured budget dimension, before conservation is claimed against it
# ======================================================================================


def test_the_measured_parent_dimension_is_the_turn_envelope() -> None:
    """§4 — inventory the dimension *before* claiming conservation against it.

    The Runtime owns exactly one durable parent capacity: `SchedulerConfig.max_turns`, a count of
    parent turns. Its spent figure is a projection over the durable log (`_resume_turn`), not a
    counter the loop holds. There is no second budget store, and R6.7 may not add one (§18/§23).
    """
    from zonghe_runtime.runtime import Actor, ExecutionLog
    from zonghe_runtime.runtime.loop import _resume_turn

    config = SchedulerConfig()
    assert config.max_turns == 50, "the one declared parent envelope, and its default"
    assert isinstance(config.delegate_eligible_terms, frozenset)

    log = ExecutionLog(run_id="r67-dim", start_wall_time=0.0)
    log.append(
        actor=Actor.RUNTIME,
        kind=RuntimeEventKind.PROOF_STATE_READ,
        authority_epoch=0,
        wall_time=0.0,
        detail="proof_state turn=0",
    )
    assert _resume_turn(log) == 1, "an ordinary parent turn costs exactly one unit"


# ======================================================================================
# §8 — FLIPPED: is the child's slice reserved, or minted beside the parent?
# ======================================================================================


def test_flipped_a_child_the_envelope_cannot_finance_is_not_issued_at_all() -> None:
    """§8 (FLIPPED) — the child's executable slice is **carved from** the parent's envelope.

    Measured before R6.7, preserved verbatim: *"the parent declares `max_turns=4`; it spends one
    turn issuing a delegation — that debit is real, and the old Q9 reading is not wrong so much as
    insufficient; the child then dispatches four actions of its own, none of which cost the parent
    anything. Measured behaviourally: 4 parent turns **plus** 4 child dispatches on a 4-unit
    envelope. The child's four actions are free work, which is the thing §3 forbids."*

    The flip is stronger than "the slice is subtracted": a parent with a 4-turn envelope **cannot
    finance a 4-action child at all**, because the charge is the issue unit *plus* the slice
    (`1 + 4 = 5`) and only 3 turns remain once the first ordinary turn has been read. So the
    delegation is a typed `BLOCKED` outcome, no `DELEGATION_STARTED` entry is written, and the
    child dispatches nothing — §12's transaction boundary, in the direction that mints no capacity.
    """
    loop, tools = _build(
        max_turns=4,
        eligible=True,
        child_turns=[_read("read-child", f"c{i}") for i in range(4)] + [_finish()],
        parent_turns=[_read("read-parent", "p1"), _finish()],
    )
    result = loop.run(spec_ref="spec-r67", run_id="r67-flip-a", start_wall_time=0.0)

    child_actions = _dispatched(tools, "read-child")
    parent_actions = _dispatched(tools, "read-parent")

    assert _started_delegations(loop) == 0, (
        "no child was issued, because the parent could not finance the whole reservation"
    )
    blocked = _details(loop, RuntimeEventKind.DELEGATION_BLOCKED)
    assert blocked, "the refusal is a typed, durable DELEGATION_BLOCKED outcome"
    assert "cannot finance this child" in blocked[0], blocked[0]
    assert child_actions == 0, (
        f"the child dispatched nothing: there was no capacity to carve its slice from "
        f"(saw {child_actions})"
    )

    # The behaviour, in the unit the envelope is denominated in: 4 turns financed 4 units of work,
    # not 8. This is the assertion the RED could not make.
    executable_units = result.turns + child_actions
    assert executable_units <= 4, (
        "R6.7 §8 conservation: the envelope finances no more work than it declares — "
        f"parent turns={result.turns} + child actions={child_actions} = {executable_units} "
        f"on max_turns=4"
    )
    assert parent_actions <= 4, parent_actions


def test_flipped_the_whole_reservation_is_charged_by_the_durable_figure() -> None:
    """§0/§7 (FLIPPED) — the durable figure charges `issue_unit + child_slice`, not the unit alone.

    Measured before R6.7, preserved verbatim: *"`spent == delegation_issues + ordinary_parent_turns`
    holds today and is blind to the child's slice: the same equation is satisfied whether the child
    dispatches zero actions or its whole ceiling, because the child's consumption appears nowhere in
    the parent's spent figure."*

    With an envelope that *can* finance the child (`max_turns=6`: one ordinary turn, one issue unit,
    a four-action slice), the durable figure is now **6**, and the old equation would have read
    **2**. The child's slice is visible in the parent's spent figure — which is what makes the
    reservation durable rather than rendered.
    """
    from zonghe_runtime.runtime.delegation import delegation_charge
    from zonghe_runtime.runtime.loop import _resume_turn

    envelope = 6
    loop, tools = _build(
        max_turns=envelope,
        eligible=True,
        child_turns=[_read("read-child", f"c{i}") for i in range(4)] + [_finish()],
        parent_turns=[_read("read-parent", "p1"), _finish()],
    )
    loop.run(spec_ref="spec-r67", run_id="r67-flip-b", start_wall_time=0.0)

    entries = [c.entry for c in loop.last_log.entries]
    issues = [e for e in entries if e.kind is RuntimeEventKind.DELEGATION_STARTED]
    reads = sum(1 for e in entries if e.kind is RuntimeEventKind.PROOF_STATE_READ)
    child_actions = _dispatched(tools, "read-child")

    assert len(issues) == 1, "premise: the envelope financed exactly one child"
    assert child_actions == 4, f"premise: the child spent its whole ceiling; saw {child_actions}"

    charge = delegation_charge(issues[0])
    assert charge.issue_unit_debits == 1
    assert charge.child_slice == 4, "the declared action ceiling is what the parent reserved"
    assert charge.total == 5

    spent = _resume_turn(loop.last_log)
    assert spent == reads + charge.total, (
        "the durable figure is ordinary parent spend + the WHOLE charge "
        f"({reads} + {charge.total}), not the issue unit alone (saw {spent})"
    )
    assert spent > len(issues) + reads, (
        "the superseded Q9 equation (issues + ordinary turns) is now false by construction — it "
        "was blind to the child's slice, which is exactly why the owner reopened the budget proof"
    )
    assert spent == reads + charge.total, (
        "the durable figure decomposes into ordinary parent spend plus the whole charge"
    )
    # The counter is not the bound, and asserting `spent <= max_turns` here would be measuring the
    # wrong thing: measured in `_probe_r67e.py`, an UNDELEGATED run's durable figure is already
    # `max_turns + 1`, because the loop reads Core proof state at the top of each iteration and only
    # then lets the Scheduler check `turn >= max_turns`. What R6.7 changed is that the child's slice
    # appears in this figure at all. The §9 bound is asserted on the *work*:
    parent_actions = _dispatched(tools, "read-parent")
    assert parent_actions + child_actions <= envelope, (
        "the same envelope also bounds the dispatched work — the child's four actions are financed "
        f"by the parent's capacity rather than added beside it (parent={parent_actions}, "
        f"child={child_actions}, envelope={envelope})"
    )

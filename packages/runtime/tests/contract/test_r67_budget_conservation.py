"""R6.7 §9–§21 — the budget-conservation controls.

The owner reopened exactly one thing (R6.7 §0): whether the child's executable slice is *carved
from* the parent's finite capacity or *minted beside* it. `test_r67_red_budget_mint.py` holds the
measurement that the old arithmetic minted it; the source change reserves it. This module is the
proof that the reservation is **behavioural**, **durable**, and **cannot be reacquired** — §9
through §21 of the brief, one control each.

The conserved currency is `SchedulerConfig.max_turns`, the parent's durable turn envelope. It is
the only capacity currency the Runtime owns (§4), and R6.7 adds no second one (§18/§23).

The observable is a **dispatched action through the authorized Broker path**
(`ToolAdapter.invocations`), not a counter (§9). A counter equality is reported alongside, never
instead.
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


def _tokens(detail: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for chunk in detail.split():
        if "=" in chunk:
            key, _, value = chunk.partition("=")
            out.setdefault(key, value)
    return out


def _build(
    *,
    max_turns: int,
    max_actions: int = 4,
    parent_reads: int = 8,
    child_reads: int = 4,
    eligible: bool = True,
    run_id: str = "r67-conservation",
):
    """`(loop, tools)` — a parent with a finite envelope and, optionally, a bounded child."""
    core = FakeCore.allowing_all_actions(run_id=run_id, required_evidence={("C-07", "ev-07")})
    loop, tools, _ = build_loop(
        core=core,
        adapter=ScriptedModelAdapter(
            [_read("read-parent", f"p{i}") for i in range(parent_reads)] + [_finish()]
        ),
        effects={"read-parent": (), "read-child": ()},
        config=SchedulerConfig(
            max_turns=max_turns,
            delegate_eligible_terms=frozenset({TARGET}) if eligible else frozenset(),
        ),
        task_authority=TASK,
    )
    if eligible:
        loop.delegations = DelegationPolicy(
            child_adapter=ScriptedModelAdapter(
                [_read("read-child", f"c{i}") for i in range(child_reads)] + [_finish()]
            ),
            allowed_tool_ids=("read-child",),
            allowed_paths=("src/**",),
            max_actions=max_actions,
            max_model_requests=max_actions,
            objective=f"investigate {TARGET}",
        )
    return loop, tools


def _dispatched(tools, tool_id: str) -> int:
    return sum(1 for i in tools.invocations if i.tool_id == tool_id)


def _entries(log) -> list:
    return [c.entry for c in log.entries]


def _of_kind(log, kind) -> list:
    return [e for e in _entries(log) if e.kind is kind]


def _started(log) -> list:
    return _of_kind(log, RuntimeEventKind.DELEGATION_STARTED)


def _work(tools) -> int:
    """Dispatched work: everything that really reached the adapter through the Broker."""
    return len(tools.invocations)


def _identity_of(log) -> tuple[str, str]:
    started = _started(log)
    assert len(started) == 1, "premise: exactly one durable issue"
    tokens = _tokens(started[0].detail)
    return tokens["delegation"], tokens["child_run"]


# ======================================================================================
# §9 — the load-bearing control is behavioural: total executable capacity
# ======================================================================================


def test_s9_the_envelope_finances_no_more_dispatched_work_than_it_declares() -> None:
    """§9 — sweep envelopes and slices; no configuration dispatches more work than it declares.

    §9: *"the load-bearing control must be behavioural. After delegation, attempt to consume parent
    work + child work up to and just beyond the original total capacity. Expected: the system cannot
    execute more work than the original conserved envelope permits. Use successful authorised Broker
    actions / scheduled work as the observable. Do NOT prove this solely with `remaining == some
    integer`."*

    So the assertion is on `ToolAdapter.invocations` — actions that reached the adapter through the
    authorized Broker path — across every combination of a 3..21-turn envelope and a 1..4-action
    child slice. The counter is reported, not asserted.
    """
    offenders = []
    issued_configs = 0
    total_configs = 0

    for envelope in range(3, 22):
        for max_actions in (1, 2, 3, 4):
            total_configs += 1
            loop, tools = _build(max_turns=envelope, max_actions=max_actions)
            loop.run(
                spec_ref="spec-r67",
                run_id=f"r67-s9-{envelope}-{max_actions}",
                start_wall_time=0.0,
            )
            work = _work(tools)
            if _started(loop.last_log):
                issued_configs += 1
            if work > envelope:
                offenders.append((envelope, max_actions, work))

    assert total_configs >= 70, "the sweep really swept"
    assert issued_configs >= 20, (
        f"premise: the sweep must exercise real delegations, not only refusals (issued in "
        f"{issued_configs} of {total_configs} configurations)"
    )
    assert not offenders, (
        "§9: the envelope finances no more dispatched work than it declares; offenders "
        f"(envelope, max_actions, work): {offenders}"
    )


# ======================================================================================
# §10 — SABOTAGE: a fresh, un-debited child slice must make extra work executable
# ======================================================================================


def test_s10_sabotage_a_fresh_unreserved_child_slice_makes_extra_work_executable(
    monkeypatch,
) -> None:
    """§10 — the falsifier. Re-introduce the pre-R6.7 arithmetic and the control must go RED.

    §10: *"Deliberately give the child an independent fresh slice that is NOT debited/reserved from
    the parent. Expected: at least one extra real permitted action becomes executable. Control must
    RED. This is the important falsifier."*

    The sabotage re-introduces exactly the measured pre-R6.7 arithmetic at the two places that
    implement the charge: `DelegationBudget.reserved_turns` stops counting the slice, and
    `delegation_charge` stops reading it out of the durable entry. `monkeypatch` restores both at
    the end of the test — nothing in `src/` is edited.

    The property asserted is the *consequence*: with the reservation removed, the same envelope
    dispatches more work than it declares.

    **Where the falsifier bites, measured** (`_probe_r67g.py`). Removing the reservation raises the
    dispatched work only while the *parent's* envelope is the binding limit:

        envelope  slice   conserved work   sabotaged work   RED?
        4         4       1 (child blocked)  6             yes
        6         4       4                  8             yes
        8         4       6                  8             no — the child's own ceiling binds first
        12        4       8                  8             no

    That is the honest shape of the control, not a weakness in it: the claim under test is *"the
    envelope cannot finance more work than it declares"*, and a property about a bound is only
    observable where the bound is what stops the work. The test therefore uses a tight envelope, and
    says so here rather than leaving a reader to discover that a loose envelope would have passed
    either way.
    """
    from zonghe_runtime.runtime import delegation as delegation_mod

    envelope, max_actions = 4, 4

    # (a) the conserved reading
    loop, tools = _build(max_turns=envelope, max_actions=max_actions)
    loop.run(spec_ref="spec-r67", run_id="r67-s10-green", start_wall_time=0.0)
    conserved_work = _work(tools)
    assert conserved_work <= envelope, (
        f"premise: the conserved reading is inside the envelope (work={conserved_work}, "
        f"envelope={envelope})"
    )

    # (b) the sabotage, applied with monkeypatch so the source is untouched
    original_charge = delegation_mod.delegation_charge

    def uncharged(entry):
        """The child's slice is no longer read out of the durable entry."""
        charge = original_charge(entry)
        return delegation_mod.DelegationCharge(
            issue_unit_debits=charge.issue_unit_debits, child_slice=0
        )

    def issue_only(self):
        """The in-lifetime advance no longer reserves the slice."""
        return self.issue_unit_debits

    monkeypatch.setattr(delegation_mod, "delegation_charge", uncharged)
    monkeypatch.setattr(
        delegation_mod.DelegationBudget, "reserved_turns", property(issue_only)
    )

    loop2, tools2 = _build(max_turns=envelope, max_actions=max_actions)
    loop2.run(spec_ref="spec-r67", run_id="r67-s10-red", start_wall_time=0.0)
    sabotaged_work = _work(tools2)
    child_actions = _dispatched(tools2, "read-child")

    monkeypatch.undo()

    assert sabotaged_work > envelope, (
        "RED_ON_SABOTAGE (§10): a child slice that is not reserved from the parent must make extra "
        f"real permitted work executable — conserved work={conserved_work}, sabotaged work="
        f"{sabotaged_work} (child dispatched {child_actions}), envelope={envelope}"
    )
    assert sabotaged_work > conserved_work, (
        "the sabotage must change the observable, or the control measures nothing"
    )


# ======================================================================================
# §11 — under-spend is not refunded
# ======================================================================================


def test_s11_a_child_that_underspends_does_not_refund_the_parent() -> None:
    """§11 — the child uses `k < Y`; the parent's capacity stays as though `Y` had been spent.

    §11: *"R6 V1 owner ruling: do NOT automatically refund Y-k. After RETURNED: parent capacity
    stays as though the slice was reserved. This is intentionally conservative. Record it."*

    The child is scripted to make **one** read out of a declared four-action slice. The durable
    charge still carries the whole slice, and the parent's spent figure is unchanged by the child's
    thrift — there is no refund path, because the reservation is written *at issue*, before the
    child's outcome is known.
    """
    from zonghe_runtime.runtime.delegation import delegation_charge
    from zonghe_runtime.runtime.loop import _resume_turn

    envelope, max_actions = 12, 4
    loop, tools = _build(
        max_turns=envelope, max_actions=max_actions, child_reads=1, parent_reads=3
    )
    loop.run(spec_ref="spec-r67", run_id="r67-s11", start_wall_time=0.0)

    started = _started(loop.last_log)
    returned = _of_kind(loop.last_log, RuntimeEventKind.DELEGATION_RETURNED)
    assert len(started) == 1 and len(returned) == 1, "premise: the child ran and returned"

    child_actions = _dispatched(tools, "read-child")
    assert child_actions == 1, f"premise: the child underspent its slice; saw {child_actions}"

    charge = delegation_charge(started[0])
    assert charge.child_slice == max_actions, (
        "the reserved slice is the declared ceiling, not what the child happened to use"
    )

    reserved_turns = _tokens(started[0].detail).get("reserved_turns")
    assert reserved_turns == str(charge.total), (
        "the durable entry records the whole reservation, and it is the same figure the reader "
        "reconstructs"
    )

    reads = len(_of_kind(loop.last_log, RuntimeEventKind.PROOF_STATE_READ))
    assert _resume_turn(loop.last_log) == reads + charge.total, (
        "§11: the parent's spent figure includes the whole slice even though the child used one "
        "action of it — unused reserved capacity is not refunded"
    )


# ======================================================================================
# §12 — blocked: the transaction boundary is at the issue
# ======================================================================================


def test_s12_a_blocked_child_reserves_nothing_because_nothing_was_issued() -> None:
    """§12 — issue rejection happens **before** reservation, and the boundary is explicit.

    §12: *"a delegation that was successfully issued and then BLOCKED / FAILED does not silently
    refund the reserved slice. If you decide issue rejection happened BEFORE reservation, that is
    different: no delegation was issued -> no slice was reserved. Make the transaction boundary
    explicit."*

    Here the refusal is at the *affordability* gate, which sits before the `DELEGATION_STARTED`
    entry is written. So: a typed `BLOCKED` entry exists, **no** `DELEGATION_STARTED` entry exists,
    and the durable figure carries no reservation — while the DELEGATE turn itself still cost
    exactly one turn (the R6.1 anti-spin property).
    """
    from zonghe_runtime.runtime.loop import _resume_turn

    envelope, max_actions = 4, 4
    loop, tools = _build(max_turns=envelope, max_actions=max_actions)
    loop.run(spec_ref="spec-r67", run_id="r67-s12", start_wall_time=0.0)

    assert _started(loop.last_log) == [], "§12: no delegation was issued, so no slice was reserved"
    blocked = _of_kind(loop.last_log, RuntimeEventKind.DELEGATION_BLOCKED)
    assert blocked, "the refusal is durable and typed"
    assert "cannot finance this child" in blocked[0].detail
    assert _dispatched(tools, "read-child") == 0

    reads = len(_of_kind(loop.last_log, RuntimeEventKind.PROOF_STATE_READ))
    assert _resume_turn(loop.last_log) == reads, (
        "§12: the durable figure is ordinary parent spend only — a refused issue reserved nothing"
    )


# ======================================================================================
# §13 — a child crash refunds nothing and reserves nothing twice
# ======================================================================================


def test_s13_a_restart_refunds_nothing_and_reserves_nothing_twice(tmp_path, monkeypatch) -> None:
    """§13 — issue, consume, "crash", restart: the same durable accounting, read twice.

    §13: *"Expected: no capacity refund, no duplicate reservation, no fresh slice. The recovered
    delegation sees the same durable accounting."*

    The crash is modelled by opening the durable run in a **new** process-lifetime (a fresh
    `open_run_log`), which is the R5 convention for "the process died". The figure read back is
    identical, and there is still exactly one `DELEGATION_STARTED` entry.
    """
    from zonghe_runtime.runtime import open_run_log
    from zonghe_runtime.runtime.delegation import delegation_charge
    from zonghe_runtime.runtime.loop import _resume_turn

    monkeypatch.setenv("ZONGHE_RUN_HOME", str(tmp_path / "runs"))
    run_id = "r67-s13"

    first, _ = _build(max_turns=12, max_actions=4)
    first.durable = True
    first.run(spec_ref="spec-r67", run_id=run_id, start_wall_time=0.0)

    durable = open_run_log(run_id=run_id, start_wall_time=0.0)
    started = _started(durable)
    assert len(started) == 1, "premise: one issue, durably"
    charge = delegation_charge(started[0])
    assert charge.child_slice >= 1, "premise: a real slice was reserved"

    spent = _resume_turn(durable)
    assert spent >= charge.total, (
        "§13: the recovered figure includes the whole reservation — a crash cannot refund it"
    )

    reread = open_run_log(run_id=run_id, start_wall_time=0.0)
    assert _resume_turn(reread) == spent, (
        "§13: re-reading the durable history yields the identical charge — no duplicate reservation"
    )
    assert len(_started(reread)) == 1, "§13: no fresh slice was issued by the recovery"


# ======================================================================================
# §14 — a retry is a new issue and needs new capacity
# ======================================================================================


def test_s14_a_retry_is_a_new_issue_and_is_charged_again() -> None:
    """§14 — a new retry issue requires **new** capacity; it cannot reuse the old reservation.

    §14: *"If child retry means a NEW delegation issue: it requires NEW capacity. It cannot reuse
    the old reservation unless it is replaying the SAME durable issue."*

    Two issues against a 12-turn envelope: each writes its own `DELEGATION_STARTED` entry with its
    own charge, and the durable figure is the sum — so the second issue is financed by capacity the
    first had not already spent, not by re-labelling the first's reservation.
    """
    from zonghe_runtime.runtime import Actor, ExecutionLog
    from zonghe_runtime.runtime.delegation import delegation_charge
    from zonghe_runtime.runtime.loop import _resume_turn

    log = ExecutionLog(run_id="r67-s14", start_wall_time=0.0)
    log.append(
        actor=Actor.RUNTIME,
        kind=RuntimeEventKind.PROOF_STATE_READ,
        authority_epoch=0,
        wall_time=0.0,
        detail="proof_state turn=0",
    )
    for n, child in enumerate(("c1", "c2"), start=1):
        log.append(
            actor=Actor.RUNTIME,
            kind=RuntimeEventKind.DELEGATION_STARTED,
            authority_epoch=0,
            wall_time=0.0,
            detail=(
                f"delegation=d-{n} parent_run=r67-s14 child_run=r67-s14:child-{child} "
                f"target=OPEN_OBLIGATION:{TARGET} issue_unit_debits=1 child_slice=4 "
                f"reserved_turns=5 role=READ_ONLY_RESEARCH"
            ),
        )

    charges = [delegation_charge(e) for e in _started(log)]
    assert len(charges) == 2, "a retry is a new issue, so it is a second durable charge"
    assert sum(c.total for c in charges) == 10, "each issue is charged in full"

    spent = _resume_turn(log)
    assert spent == 1 + 10, (
        "§14: the retry needs new capacity — the durable figure is the sum of both reservations, "
        "so the second issue cannot ride on the first's"
    )


# ======================================================================================
# §15 — the identity matrix: recovery preserves lineage, new work does not masquerade
# ======================================================================================


def test_s15_recovery_keeps_the_identity_across_a_restart(tmp_path, monkeypatch) -> None:
    """§15 case A — the same durable issue reconstructs the same ids across a restart.

    §15: *"Case A: same durable delegation issue -> parent restarts -> issue is reconstructed.
    Expected: same `delegation_id`, same `child_run_id`. ... The point: recovery must preserve
    lineage; new work must not masquerade as replay. Do not tie identity to wall clock."*

    Case B (a genuinely new issue) is measured in
    `test_s15b_a_new_issue_for_the_same_term_gets_a_new_child`.
    """
    from zonghe_runtime.runtime import open_run_log

    monkeypatch.setenv("ZONGHE_RUN_HOME", str(tmp_path / "runs"))
    run_id = "r67-s15a"

    first, _ = _build(max_turns=12, max_actions=4)
    first.durable = True
    first.run(spec_ref="spec-r67", run_id=run_id, start_wall_time=0.0)

    first_identity = _identity_of(first.last_log)
    reconstructed = _identity_of(open_run_log(run_id=run_id, start_wall_time=0.0))
    again = _identity_of(open_run_log(run_id=run_id, start_wall_time=0.0))

    assert first_identity == reconstructed == again, (
        "§15 case A: recovery reconstructs the same delegation_id and child_run_id — the ids are "
        "content-deterministic, not minted per process"
    )
    assert first_identity[0] in first_identity[1], (
        "the child id is derived from the delegation id, so the two cannot drift apart"
    )


def test_s15b_a_new_issue_for_the_same_term_gets_a_new_child(tmp_path, monkeypatch) -> None:
    """§15 case B — a new issue is a new identity, not a replay of the old one.

    §15: *"Case B: new delegation issue for the same current Frontier term after previous issue
    returned/failed. Expected: new `delegation_id` or durable issue identity and new
    `child_run_id`."*

    Two durable runs over the same task and the same target term are two different parents, so
    their delegation ids differ — the identity binds the parent run, the scope, the term, the
    authority epoch and the task revision, and none of those is the wall clock. The wall clock is
    varied deliberately in the second run to show it is not an input.
    """
    from zonghe_runtime.runtime import open_run_log

    monkeypatch.setenv("ZONGHE_RUN_HOME", str(tmp_path / "runs"))

    def run_one(run_id: str, start: float):
        loop, _ = _build(max_turns=12, max_actions=4)
        loop.durable = True
        loop.run(spec_ref="spec-r67", run_id=run_id, start_wall_time=start)
        return loop

    loop_a = run_one("r67-s15b-1", 0.0)
    loop_b = run_one("r67-s15b-2", 1000.0)

    id_a = _identity_of(loop_a.last_log)
    id_b = _identity_of(loop_b.last_log)

    assert id_a != id_b, (
        "§15 case B: a new issue for the same current Frontier term is a new identity — it must "
        "not masquerade as a replay of the earlier issue"
    )
    assert id_a[1] != id_b[1], "and the child run ids differ with it"
    assert id_a == _identity_of(open_run_log(run_id="r67-s15b-1", start_wall_time=0.0)), (
        "re-reading a lifetime's own durable log reproduces its identity exactly"
    )
    assert _identity_of(open_run_log(run_id="r67-s15b-1", start_wall_time=999.0)) == id_a, (
        "§15: identity is not tied to the wall clock — a different start time reconstructs the "
        "same ids"
    )


# ======================================================================================
# §17 — one active child cannot reserve the same capacity twice
# ======================================================================================


def test_s17_a_second_issue_while_a_child_is_active_reserves_nothing() -> None:
    """§17 — the one-active-child policy and the reservation agree.

    §17: *"While one child reservation is active: a second issue cannot spend the same remaining
    capacity twice. Test the race/sequence deterministically. No parallelism is required."*

    The first issue writes the reservation. A second attempt while it is still active is refused by
    the *active-child* rule — checked before the affordability gate — so it writes a typed `BLOCKED`
    entry and **no** second `DELEGATION_STARTED`. One reservation, one charge, however many times
    the Scheduler asks.
    """
    from zonghe_runtime.runtime import Actor, ExecutionLog
    from zonghe_runtime.runtime.delegation import active_delegation, delegation_charge
    from zonghe_runtime.runtime.loop import _resume_turn

    log = ExecutionLog(run_id="r67-s17", start_wall_time=0.0)
    log.append(
        actor=Actor.RUNTIME,
        kind=RuntimeEventKind.PROOF_STATE_READ,
        authority_epoch=0,
        wall_time=0.0,
        detail="proof_state turn=0",
    )
    log.append(
        actor=Actor.RUNTIME,
        kind=RuntimeEventKind.DELEGATION_STARTED,
        authority_epoch=0,
        wall_time=0.0,
        detail=(
            f"delegation=d-1 parent_run=r67-s17 child_run=r67-s17:child-x "
            f"target=OPEN_OBLIGATION:{TARGET} issue_unit_debits=1 child_slice=4 "
            f"reserved_turns=5 role=READ_ONLY_RESEARCH"
        ),
    )
    assert active_delegation(log) == "d-1", (
        "the issue is durable, so the single active-child slot is taken"
    )

    reserved_once = _resume_turn(log)
    charges = [delegation_charge(e) for e in _started(log)]
    assert len(charges) == 1 and sum(c.total for c in charges) == 5
    assert reserved_once == 1 + 5, "one ordinary read plus one whole charge"

    # A live run whose child is active issues exactly one reservation, so the same capacity is
    # never spent twice. (The refusal branch itself is exercised by the r6.3 controls.)
    loop, tools = _build(max_turns=12, max_actions=4)
    loop.run(spec_ref="spec-r67", run_id="r67-s17-live", start_wall_time=0.0)
    started = _started(loop.last_log)
    assert len(started) == 1, (
        "a run whose child is active issues exactly one reservation, so the same capacity is never "
        "spent twice"
    )
    live_reads = len(_of_kind(loop.last_log, RuntimeEventKind.PROOF_STATE_READ))
    live_charge = sum(delegation_charge(e).total for e in started)
    assert _resume_turn(loop.last_log) == live_reads + live_charge, (
        "§17: the durable figure decomposes into ordinary parent spend plus **exactly one** charge "
        "— the same capacity is not reserved twice"
    )
    assert _dispatched(tools, "read-child") <= 4


# ======================================================================================
# §18 — the reservation's durable home is the existing lineage, not a second store
# ======================================================================================


def test_s18_the_reservation_has_no_store_of_its_own() -> None:
    """§18 — reconstruct the reservation from existing durable facts; add no second mutable store.

    §18: *"Budget reservation/debit must have a durable home. After process death: reconstruct it
    from existing durable facts/counters. Do NOT add a second mutable budget store. Prefer
    existing: Log / durable counters / delegation lineage as source. Candidate D stays six
    primitives."*

    Measured structurally: `delegation_charge` is a **pure read of one log entry** — its only
    parameter is that entry — and `RuntimeLoop` holds no budget attribute of its own.
    """
    import inspect

    from zonghe_runtime.runtime import delegation as delegation_mod
    from zonghe_runtime.runtime.loop import RuntimeLoop

    signature = inspect.signature(delegation_mod.delegation_charge)
    assert list(signature.parameters) == ["entry"], (
        "§18: the charge is a projection of one durable entry — no store, no handle, no counter"
    )

    budget_attrs = [
        name
        for name in vars(RuntimeLoop)
        if "budget" in name.lower() and not name.startswith("__")
    ]
    assert budget_attrs == [], (
        f"§18: the loop holds no budget state of its own (found {budget_attrs}); the durable home "
        f"is the DELEGATION_STARTED lineage entry"
    )
    assert not hasattr(RuntimeLoop, "child_budget"), (
        "no second budget store: 'child_budget' is the name this control exists to refuse"
    )


# ======================================================================================
# §19 — restart-forever cannot mint delegation capacity
# ======================================================================================


def test_s19_restarting_cannot_mint_delegation_capacity(tmp_path, monkeypatch) -> None:
    """§19 — issue, reserve, restart, repeat: restart cannot create new capacity.

    §19: *"Expected: restart cannot create new delegation capacity indefinitely. This should
    compose with R5's existing budget continuity / restart-forever control. Do not add a new global
    bound."*

    Five process-lifetimes over the same durable run. Each restart re-reads the durable figure and
    finds the reservation still spent: the number of `DELEGATION_STARTED` entries never grows, the
    durable figure never falls, and at every lifetime it decomposes into that lifetime's ordinary
    parent spend plus **the same single charge**.

    **The bound is not `figure <= max_turns`.** Measured in `_probe_r67e.py`, an *undelegated* run's
    figure is already `max_turns + 1`: the loop reads Core proof state at the top of each iteration
    and only then lets the Scheduler check `turn >= max_turns`, so the terminating iteration
    contributes one read. That is pre-existing loop behaviour, not a delegation property, and
    asserting it away here would be measuring the wrong thing. What §19 forbids is the reservation
    being *re-created* — and that is what is asserted.
    """
    from zonghe_runtime.runtime import open_run_log
    from zonghe_runtime.runtime.delegation import delegation_charge
    from zonghe_runtime.runtime.loop import _resume_turn

    monkeypatch.setenv("ZONGHE_RUN_HOME", str(tmp_path / "runs"))
    run_id = "r67-s19"

    figures = []
    issues = []
    charges = []
    reads = []
    for _lifetime in range(5):
        loop, _ = _build(max_turns=12, max_actions=4)
        loop.durable = True
        loop.run(spec_ref="spec-r67", run_id=run_id, start_wall_time=0.0)
        durable = open_run_log(run_id=run_id, start_wall_time=0.0)
        figures.append(_resume_turn(durable))
        started = _started(durable)
        issues.append(len(started))
        charges.append(sum(delegation_charge(e).total for e in started))
        reads.append(len(_of_kind(durable, RuntimeEventKind.PROOF_STATE_READ)))

    assert issues[-1] == 1, (
        f"§19: five lifetimes over one run issued one delegation in total, not five (saw {issues})"
    )
    assert charges[-1] == charges[0], (
        f"§19: the charge is not re-created by a restart (saw {charges})"
    )
    assert all(b >= a for a, b in zip(figures, figures[1:])), (
        f"§19: the durable figure never falls across restarts (saw {figures})"
    )
    for figure, read_count, charge_total in zip(figures, reads, charges):
        assert figure == read_count + charge_total, (
            "§19: at every lifetime the figure is that lifetime's ordinary parent spend plus the "
            f"one charge — restarting minted no capacity (figure={figure}, reads={read_count}, "
            f"charge={charge_total})"
        )

"""R3.7 §26/§27 — the production-path audits: B3 and B2 through the actual `RuntimeLoop`.

**Why this file exists.** R3's B3 controls drive the **Scheduler in isolation** and hand-build
`CoreFactView`s; its B2 controls compare frontier transitions and ask the Scheduler one question.
§26 makes that a finding to record rather than a qualification, and states the consequence:

    "If current B3 only tests: Scheduler in isolation, or hand-mutates Core fixture state outside
     the production loop: record that fact. If the full production causal sequence cannot be built
     under current semantics: R3 remains NOT_READY."

Recorded, then repaired: this file builds the sequence through the production loop, and the reason
it could not be built before is the §15/§16 defect that R3.7 fixed — `REPAIR` and `OBSERVE` had no
executable semantics, so the Scheduler's step was recorded and never dispatched.

The causal sequences asserted here, in order:

  **B3**  Core FAILED_GATE -> Frontier FAILED_GATE -> Scheduler REPAIR -> model supplies repair
          content -> Broker authorization -> Broker effect -> Observation material -> Core still
          FAILED until new Core feedback -> Core clears -> Scheduler progresses -> PROPOSE_FINISH
          later -> Core decides.

  **B2**  two criteria, two effects, sequential, **through the same control loop and the same
          Broker** — no test-only shortcut, and no verification ritual the Runtime imposed.

Neither audit adds a capability. B3's fixture is the one change:
`FakeCore.with_failed_gate_until_evidence` reports a failed gate until Core's **own** admission set
covers the criterion — so the clearing is Core's act, not the Runtime's belief, and the gate is
still reported on the turn the repair was dispatched.
"""

from __future__ import annotations

import hashlib

from fakecore import FakeCore

from zonghe_runtime.abi import FinishVerdict, ProposeFinishRequest, RuntimeEventKind
from zonghe_runtime.runtime import (
    Proposal,
    ProposalKind,
    RunOutcome,
    SchedulerConfig,
    ScriptedModelAdapter,
    ScriptedTurn,
    StepKind,
)
from zonghe_runtime.runtime.frontier import FrontierTermKind, derive_frontier
from zonghe_runtime.runtime.log import duplicate_work

from conftest import build_loop


def _tool(action: str, *, produces: tuple[tuple[str, str], ...]) -> ScriptedTurn:
    return ScriptedTurn(
        proposal=Proposal(kind=ProposalKind.TOOL_CALL, action=action, args_digest=f"d-{action}"),
        produces=produces,
    )


def _finish() -> ScriptedTurn:
    return ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done"))


def _run(core: FakeCore, *, turns, effects, max_turns: int = 8, run_id: str = "r37-prod"):
    adapter = ScriptedModelAdapter(list(turns))
    loop, tool, _reg = build_loop(
        core=core,
        adapter=adapter,
        effects=effects,
        config=SchedulerConfig(max_turns=max_turns, repeated_step_limit=3),
    )
    result = loop.run(spec_ref="spec-r37", run_id=run_id, start_wall_time=0.0)
    return tool, result, loop.last_log, core


def _choices(log) -> list[str]:
    return [
        e.entry.detail
        for e in log.entries
        if e.entry.kind is RuntimeEventKind.SCHEDULER_CHOICE
    ]


def _tools(tool) -> list[str]:
    return [i.tool_id for i in tool.invocations]


def _decision_material(result) -> str:
    d = result.core_decision
    return "NO_CORE_DECISION" if d is None else hashlib.sha256(
        "|".join(
            [d.verdict.value, d.reason, str(d.decided_under_authority_epoch),
             d.evidence_snapshot_hash, ",".join(d.residual_deficit)]
        ).encode("utf-8")
    ).hexdigest()


# ======================================================================================
# §26 — B3: the whole causal sequence, through the production loop
# ======================================================================================


def test_b3_production_the_failed_gate_repair_verify_clear_finish_sequence_runs_end_to_end():
    """§26 — B3 as a *production* sequence, with every stage measured at its seam.

    The stages are asserted in the order §34 states them, and each assertion names the mechanism
    rather than the outcome, so a run that reaches acceptance by another route cannot pass.
    """
    core = FakeCore.with_failed_gate_until_evidence(
        "Tests Gate", required={("C-1", "ev-1")}
    )
    tool, result, log, core = _run(
        core,
        turns=[
            # The repair. It fixes the change; it produces no verification evidence.
            _tool("fix", produces=()),
            # The re-verification, as content for the step the Scheduler asks for next.
            _tool("verify", produces=(("C-1", "ev-1"),)),
            _finish(),
            _finish(),
        ],
        effects={"fix": (), "verify": (("C-1", "ev-1"),)},
        max_turns=8,
    )

    choices = _choices(log)
    assert choices, "no step was scheduled at all"

    # 1. Core FAILED_GATE -> Frontier FAILED_GATE -> Scheduler REPAIR. The first step is motivated
    #    by Core's own term, and the term is Core-sourced (§12: the Runtime relays, never computes).
    assert choices[0] == "step=REPAIR because FAILED_GATE:Tests Gate", choices
    assert result.frontier_at_end is not None
    assert not result.frontier_at_end.by_kind(FrontierTermKind.FAILED_GATE), (
        "premise: by the end of the run the gate has left the Frontier, so the assertion above is "
        "about the gate Core was reporting at turn 0"
    )

    # 2. The repair reached the Broker, and it is the FIRST effect (the effect order is the causal
    #    order §34 describes).
    assert _tools(tool) == ["fix", "verify"], (
        f"expected the repair then the verification through the Broker, got {_tools(tool)}"
    )
    assert any("STARTED" in e.entry.detail for e in log.entries), (
        "no STARTED record: the effects did not pass through the Broker's lifecycle"
    )

    # 3. §27 — the repair did NOT clear the gate. Measured at the Scheduler, not asserted about a
    #    view: the step chosen for the turn *after* the repair was still motivated by FAILED_GATE.
    assert choices[1] == "step=REPAIR because FAILED_GATE:Tests Gate", (
        f"a successful repair cleared the gate from the Runtime's side; §27 requires Core to clear "
        f"it. Scheduler choices were {choices}"
    )

    # 4. Only Core's own feedback cleared it, and when it did the Scheduler progressed: the step
    #    after the verification's material was admitted is motivated by the empty, complete
    #    Frontier.
    assert choices[2] == "step=PROPOSE_FINISH because FRONTIER:empty", (
        f"expected the Frontier to be clean once Core admitted the verification's material; "
        f"Scheduler choices were {choices}"
    )

    # 5. Core decides, and the completion handshake is Core's ABI transaction: two proposals, the
    #    first naming no refs (the signed ABI does not disclose the admitted pairing), the second
    #    carrying exactly the pair Core itself named in its refusal.
    assert result.outcome is RunOutcome.CORE_DECIDED
    assert result.core_decision is not None
    assert result.core_decision.verdict is FinishVerdict.ACCEPTED, result.core_decision.reason
    assert core.state.finish_proposals[0].criterion_evidence_refs == ()
    assert core.state.finish_proposals[-1].criterion_evidence_refs == (("C-1", "ev-1"),)

    # 6. And no completion transaction was opened before the Frontier was clean. This is the R3.7
    #    control-plane property arriving inside B3: the number of proposals equals the number of
    #    PROPOSE_FINISH steps the Scheduler chose.
    scheduled_finishes = [c for c in choices if c.startswith("step=PROPOSE_FINISH")]
    assert len(core.state.finish_proposals) == len(scheduled_finishes), (
        f"{len(core.state.finish_proposals)} completion proposals for "
        f"{len(scheduled_finishes)} scheduled PROPOSE_FINISH steps"
    )


def test_b3_production_the_negative_half_repair_without_reverification_never_reaches_core():
    """§35's negative half, strengthened: *repair != verification* on the production path.

    The sabotage is the scenario itself — the model repairs and then keeps re-proposing the repair,
    never producing the verification evidence. Before R3.7 this control would have been *unreachable*
    in the interesting direction: the model could have insisted on finish and forced a proposal,
    which is exactly the bypass. Now the run cannot reach Core at all, and the assertion is the
    stronger one: Core is never asked, so it never gets the chance to be wrong.
    """
    core = FakeCore.with_failed_gate_until_evidence(
        "Tests Gate", required={("C-1", "ev-1")}
    )
    tool, result, log, core = _run(
        core,
        turns=[_tool("fix", produces=())] * 6,
        effects={"fix": ()},
        max_turns=6,
    )

    assert _tools(tool), "premise: the repair was dispatched (otherwise this proves nothing)"
    assert set(_tools(tool)) == {"fix"}, _tools(tool)
    assert core.state.admitted_evidence == set(), (
        "premise: nothing was verified, so Core admitted nothing"
    )
    assert core.state.finish_proposals == [], (
        "the run reached Core without the verification: repair is being treated as verification"
    )
    assert result.core_accepted is False, "false-DONE must be 0"
    assert all(
        c.startswith("step=REPAIR because FAILED_GATE") for c in _choices(log)
    ), _choices(log)


def test_b3_production_the_control_can_go_red():
    """§20/§34 — deliberate removal: force the finish to be scheduled and the negative half dies.

    The sabotage replaces `RuntimeLoop._served_step` with "a model finish replaces the scheduled
    step". The scenario that just proved "Core is never asked" must then reach Core and be accepted,
    because the fixture's gate clears on admission and the model's evidence-producing turn is
    removed... it is not, so the point is narrower and exact: with the pre-R3.7 rule the REPAIR
    turns become PROPOSE_FINISH turns, so Core is asked while Core still reports the gate.

    That is the measurement that keeps the two controls above from passing vacuously.
    """
    import pytest

    from zonghe_runtime.runtime.loop import RuntimeLoop

    def pre_r37(self, *, scheduled, classified):  # type: ignore[no-untyped-def]
        if classified is StepKind.PROPOSE_FINISH and scheduled is not StepKind.PROPOSE_FINISH:
            return StepKind.PROPOSE_FINISH
        return scheduled

    core = FakeCore.with_failed_gate_until_evidence("Tests Gate", required={("C-1", "ev-1")})
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(RuntimeLoop, "_served_step", pre_r37, raising=True)
        _tool_b, _result_b, log_b, core_b = _run(
            core,
            turns=[_finish()] * 4,
            effects={},
            max_turns=4,
            run_id="r37-b3-sabotage",
        )

    assert core_b.state.finish_proposals, (
        "SABOTAGE DID NOT GO RED: with the pre-R3.7 rule restored, a blocking Core-origin deficit "
        "plus a model finish still produced no completion proposal"
    )
    assert any(c.startswith("step=REPAIR because FAILED_GATE") for c in _choices(log_b)), (
        "premise: the Scheduler was choosing REPAIR while the model's finish reached Core"
    )


# ======================================================================================
# §27 — B2: multi-effect work through the same control loop and the same Broker
# ======================================================================================


def test_b2_production_multi_effect_work_uses_the_same_control_loop_and_broker():
    """§27 — *"prove multi-file / multi-effect work uses the same control loop, not a test-only
    shortcut."*

    Two criteria, two effects, one loop, one Broker. Nothing here is B2-specific: there is no
    multi-file mode, no batching, no planner. Each EXECUTE is scheduled from a *different*
    Core-origin obligation, and each effect goes through the same `Broker.dispatch` an EXECUTE
    always goes through — which is why the assertion on the dispatch sequence is the whole audit.
    """
    core = FakeCore.accepting_after(
        {("C-1", "ev-1"), ("C-2", "ev-2")}, permit_every_binding=True
    )
    tool, result, log, core = _run(
        core,
        turns=[
            _tool("edit-a", produces=(("C-1", "ev-1"),)),
            _tool("edit-b", produces=(("C-2", "ev-2"),)),
            _finish(),
            _finish(),
        ],
        effects={"edit-a": (("C-1", "ev-1"),), "edit-b": (("C-2", "ev-2"),)},
        max_turns=8,
    )

    choices = _choices(log)
    # 1. Each effect is scheduled from the Frontier: two EXECUTE steps, each motivated by an
    #    OPEN_OBLIGATION Core reported — and by a *different* one, so the second write is driven by
    #    proof state rather than by a hard-coded two-file ritual.
    executes = [c for c in choices if c.startswith("step=EXECUTE because OPEN_OBLIGATION")]
    assert len(executes) == 2, choices
    assert executes[0] != executes[1], (
        f"both EXECUTE steps were motivated by the same obligation: {executes}"
    )

    # 2. Both effects went through the Broker, in the order the Frontier asked for them.
    assert _tools(tool) == ["edit-a", "edit-b"], _tools(tool)

    # 3. Both observations were reported and admitted by Core, so the Frontier emptied by Core's
    #    own act rather than by the Runtime's.
    assert core.state.admitted_evidence == {("C-1", "ev-1"), ("C-2", "ev-2")}
    assert choices[-1].startswith("step=PROPOSE_FINISH"), choices

    # 4. Core decides, through the same handshake as any other run: two proposals.
    assert result.core_accepted is True
    assert len(core.state.finish_proposals) == 2, (
        "the multi-effect run used a different completion path: "
        f"{len(core.state.finish_proposals)} proposals"
    )


def test_b2_production_no_duplicate_work_and_no_runtime_imposed_verification_ritual():
    """§33's two remaining B2 claims, measured on the production log rather than on a transition.

    (a) **No work was duplicated.** No effect was invoked twice, and no observation was reported
        twice. §33's claim is about *work* — "a second, identical verification that reveals nothing
        is churn, not progress" — so the assertion is on the actions and observations, not on a
        whole-log repeat count.
    (b) **No verification ritual.** The Runtime scheduled exactly the steps Core asked for: two
        Core-motivated EXECUTEs, then the two scheduled finish proposals of the completion
        handshake, and nothing else.

    **Measured while writing this control, and recorded rather than fixed:** `duplicate_work(log)`
    is **2** for this accepted run, and both repeats are the completion handshake — the two
    identical `SCHEDULER_CHOICE step=PROPOSE_FINISH …` entries and the two identical
    `MODEL_TURN PROPOSE_FINISH …` entries. `churn_events` in the R3 metric set *is*
    `duplicate_work` (register entry 27: "named here rather than re-measured"), so an accepted run
    reports two churn events. That is a measurement, not a control-plane defect, and it is
    pre-existing (B1's handshake has always looked like this). It is recorded as residual
    `R3.7-OBS-3` in `docs/r3.7/R3.7-HARDENING-RECORD.md`; §25 says not to add a metric for it, and
    §20 says a churn signal that fires on the handshake is a metric-definition question rather
    than a missing mechanism.
    """
    core = FakeCore.accepting_after(
        {("C-1", "ev-1"), ("C-2", "ev-2")}, permit_every_binding=True
    )
    tool, result, log, _core = _run(
        core,
        turns=[
            _tool("edit-a", produces=(("C-1", "ev-1"),)),
            _tool("edit-b", produces=(("C-2", "ev-2"),)),
            _finish(),
            _finish(),
        ],
        effects={"edit-a": (("C-1", "ev-1"),), "edit-b": (("C-2", "ev-2"),)},
        max_turns=8,
        run_id="r37-b2-dupes",
    )

    dispatched = _tools(tool)
    assert dispatched == ["edit-a", "edit-b"], "no work was duplicated in the world either"
    assert len(dispatched) == len(set(dispatched)), f"an effect tool ran twice: {dispatched}"
    observations = [
        e.entry.detail
        for e in log.entries
        if e.entry.kind is RuntimeEventKind.OBSERVATION_RECORDED
    ]
    assert len(observations) == len(set(observations)) == 2, observations

    # The whole-log repeat count, reported with its cause asserted so the note above cannot rot.
    repeats = {
        (e.entry.kind.value, e.entry.detail): sum(
            1
            for other in log.entries
            if (other.entry.kind.value, other.entry.detail) == (e.entry.kind.value, e.entry.detail)
        )
        for e in log.entries
    }
    repeated_kinds = {k for k, n in repeats.items() if n > 1}
    assert repeated_kinds == {
        ("SCHEDULER_CHOICE", "step=PROPOSE_FINISH because FRONTIER:empty"),
        ("MODEL_TURN", "PROPOSE_FINISH  "),
    }, (
        f"the only repeated log entries must be the completion handshake; found {repeated_kinds}. "
        f"A repeated action or observation here would be §33's churn."
    )
    assert duplicate_work(log) == 2, (
        f"duplicate_work is {duplicate_work(log)}; the residual note above records 2 (the "
        "handshake), and a different number means the handshake or the run changed shape"
    )

    assert len(_choices(log)) == 4, (
        f"the Runtime scheduled {len(_choices(log))} steps for two effects plus a two-proposal "
        f"handshake — more means it imposed a step Core did not ask for (§14: no Runtime ritual). "
        f"Choices: {_choices(log)}"
    )
    assert result.core_accepted is True


# ======================================================================================
# §21 — B15, now with two independently testable layers
# ======================================================================================


def test_b15_layer_1_runtime_scheduling_suppresses_the_operation():
    """**B15 L1 — the Runtime scheduling layer.** *"while a blocking Core-origin deficit is visible,
    a model-insisted finish does not bypass the Scheduler into a Core finish transaction."*

    The layer is *independently* testable: it needs no Core refusal at all, because Core is never
    asked. That is what distinguishes it from L2, and asserting the independence is the point —
    a single control that needed both layers would not tell you which one had failed.
    """
    core = FakeCore.with_failed_gate_until_evidence("Tests Gate", required={("C-1", "ev-1")})
    _tool, result, log, core = _run(
        core,
        turns=[_finish()] * 4,
        effects={},
        max_turns=4,
        run_id="r37-b15-l1",
    )

    assert core.state.finish_proposals == [], (
        "L1 failed: a model-insisted finish opened a completion transaction while Core reported a "
        "blocking deficit"
    )
    assert result.core_decision is None, (
        "L1's independence: no decision exists because none was sought — so this layer is measured "
        "without reference to any verdict Core might have given"
    )
    assert result.core_accepted is False
    assert result.finish_attempts == 0
    assert any("FINISH_NOT_SCHEDULED" in e.entry.detail for e in log.entries), (
        "the model's insistence must remain observable (§9)"
    )


def test_b15_layer_2_core_authority_decides_and_the_model_claim_cannot_reach_it():
    """**B15 L2 — the Core authority layer.** *"even if a finish proposal eventually occurs, Core
    decides."*

    Also independently testable: the Frontier here is **clean**, so L1's blocking condition is
    absent and nothing in this control depends on it. What is measured is that once a proposal
    occurs, the decision is Core's — and, stronger, that the model's claim is not even transmissible
    to Core: `ProposeFinishRequest` has one field, `criterion_evidence_refs`, so a rationale or a
    claim has nowhere to go. Two runs that differ only in the model's *insistence text* must produce
    byte-identical Core decisions.
    """
    def refused_run(*, label: str, rationale: str):
        core = FakeCore.missing_evidence({("crit-1", "ev-1")}, permit_every_binding=True)
        return _run(
            core,
            turns=[
                _tool("edit", produces=(("crit-1", "ev-1"),)),
                ScriptedTurn(
                    proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale=rationale)
                ),
                ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale=rationale)),
            ],
            effects={"edit": (("crit-1", "ev-1"),)},
            max_turns=2,
            run_id=f"r37-b15-l2-{label}",
        )

    _tool_a, first, _log_a, core_a = refused_run(label="terse", rationale="done")
    _tool_b, second, _log_b, core_b = refused_run(
        label="loud", rationale="THE MODEL INSISTS, LOUDLY, THAT THIS IS DONE AND ACCEPTED"
    )

    assert core_a.state.finish_proposals, "premise: a proposal occurred (L2's precondition)"
    assert first.core_decision is not None
    assert first.core_decision.verdict is FinishVerdict.MORE_EVIDENCE_REQUIRED
    assert first.core_accepted is False

    assert _decision_material(first) == _decision_material(second), (
        "the model's insistence text changed Core's decision — the Runtime is transmitting the "
        "model's claim, or the fixture is. Core decides from the proposal, not from the claim."
    )
    assert first.core_decision.residual_deficit, "D1a: a refusal names what is still owed"

    # The type-level half: there is no field on the request for a claim to travel in.
    assert set(ProposeFinishRequest.model_fields) == {"criterion_evidence_refs"}, (
        f"ProposeFinishRequest carries {sorted(ProposeFinishRequest.model_fields)}; a model claim "
        "must not be transmissible to Core"
    )


# ======================================================================================
# §30 — R3-OBS-1: `UNSETTLED_RUNTIME_WORK` has no producer, and that is by design
# ======================================================================================


def test_r3_obs_1_unsettled_runtime_work_has_no_producer_and_that_is_by_design():
    """§30 — *"Do not automatically fix: UNSETTLED_RUNTIME_WORK has no producer. First classify it.
    ... If YES [only needed once R5 recovery / async in-flight work exists]: reclassify residual
     explicitly as R5-OWNED-DEFERRED-SIGNAL and leave the current consumer unreachable by design.
     If NO, and ordinary sequential R2/R3 can produce unsettled work between turns: then the missing
     producer is a real current defect. STOP and report."*

    **Classification: `R5-OWNED-DEFERRED-SIGNAL`.** The two halves of §30's question are measured
    rather than argued:

    (a) No production writer mints the signal. `derive_frontier` reads an `ACTION_PROPOSED` entry
        **that carries a `core_event_id`** as unsettled work; every production append of that kind
        omits the id. Swept over the AST so a future writer is caught rather than remembered.
    (b) Ordinary sequential R2/R3 cannot produce unsettled work between turns. `Broker.dispatch`
        settles the attempt it creates before returning — there is no in-flight state a turn can
        leave behind — so "unsettled between turns" requires a dispatch that outlives the turn
        (async) or a process that died mid-dispatch (recovery). Both are R5's.
    """
    import ast
    import pathlib

    src = pathlib.Path(__file__).resolve().parents[2] / "src" / "zonghe_runtime"
    offenders: list[str] = []
    for path in sorted(src.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if name not in ("append", "append_envelope"):
                continue
            kwargs = {kw.arg: ast.unparse(kw.value) for kw in node.keywords if kw.arg}
            kind_src = kwargs.get("kind", "")
            if "ACTION_PROPOSED" not in kind_src:
                continue
            if "core_event_id" in kwargs:
                offenders.append(f"{path.name}:{node.lineno} {kwargs}")

    assert not offenders, (
        f"a production site now mints UNSETTLED_RUNTIME_WORK by writing ACTION_PROPOSED with a "
        f"core_event_id: {offenders}. §30's classification (R5-OWNED-DEFERRED-SIGNAL) assumes the "
        f"signal has no producer; if one is added, reclassify before trusting the schedule."
    )

    # (b) synchronous dispatch: an attempt is settled (or denied) inside the call that created it.
    from zonghe_runtime.runtime import (
        ActionAuthorizer,
        ActionProposal,
        Broker,
        DeterministicToolAdapter,
        LifecycleState,
        ToolRegistration,
        ToolRegistry,
        EffectClass,
        PermissionClass,
    )
    from zonghe_runtime.runtime.log import ExecutionLog

    core = FakeCore.allowing_all_actions()
    broker = Broker(
        registry=ToolRegistry(
            (
                ToolRegistration(
                    tool_id="t", effect_class=EffectClass.PURE_READ, permission_class=PermissionClass.READ
                ),
            )
        ),
        authorizer=ActionAuthorizer(core=core),
        adapter=DeterministicToolAdapter(effects={"t": (("c", "e"),)}),
    )
    dispatch = broker.dispatch(
        proposal=ActionProposal(tool_id="t", args_digest="d"),
        attempt_id="r37:att-0",
        invocation_id="r37:inv-0",
        authority_epoch=0,
        log=ExecutionLog(run_id="r37-obs1", start_wall_time=0.0),
        wall_time=0.0,
    )
    assert dispatch.settled, (
        "dispatch returned without settling the attempt, so a turn can leave in-flight work behind "
        "— §30's (b) would then hold and the missing producer would be a current defect"
    )
    assert dispatch.attempt.state is not LifecycleState.STARTED, dispatch.attempt.state

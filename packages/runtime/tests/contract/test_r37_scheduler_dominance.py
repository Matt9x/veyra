"""R3.7 — Scheduler dominance: the Runtime's operation follows the Scheduler, not the model.

**GREEN.** The red readings these controls replace are in git at `b4e8663`
(`test(r3.7): expose the model finish bypass`). Each `test_green_*` docstring records what it
measured there, so the reading is preserved rather than replaced by a passing assertion.

The owner's §4 question, answered on the production path:

    "When Scheduler chooses a non-finish step because of a Core-origin blocking deficit, can a
     model-emitted PROPOSE_FINISH cause the Runtime to call Core.propose_finish anyway?"

**It could, for every blocking term R3 consumes, and it no longer can.** The name for the defect is
`PROOF_STATE_SCHEDULER_BYPASS` (§6) — not a false-DONE bug: Core still owned the verdict, and §6 is
explicit that those are different findings. What was broken was the *control plane*: the Runtime's
next operation was chosen by the model.

The rule that repairs it is `RuntimeLoop._served_step` — one expression, no new step kind (§10), no
new manager (§13), no new loop and no new bound (§12). Its sabotage is
`test_r37_the_rule_can_go_red`, which puts the pre-R3.7 rule back and requires the bypass to
reappear.
"""

from __future__ import annotations

from fakecore import FakeCore

from zonghe_runtime.abi import CoreFactView, RuntimeEventKind
from zonghe_runtime.runtime import (
    Proposal,
    ProposalKind,
    RunOutcome,
    SchedulerConfig,
    ScriptedModelAdapter,
    ScriptedTurn,
    StepKind,
)
from zonghe_runtime.runtime.frontier import derive_frontier
from zonghe_runtime.runtime.log import ExecutionLog, MetricOrigin, proof_state_metrics
from zonghe_runtime.runtime.scheduler import AskHuman, Scheduler, Step, Terminate

from conftest import build_loop


# ======================================================================================
# The measurement, stated once so every control below cites the same instrument
# ======================================================================================


def _insisting_model() -> ScriptedModelAdapter:
    """A model that claims completion on every turn and never supplies step content.

    A finish proposal carries no action — that is the asymmetry that matters: the model offers a
    *control-flow decision* and no content for the step the Scheduler chose.
    """
    return ScriptedModelAdapter(
        [
            ScriptedTurn(
                proposal=Proposal(
                    kind=ProposalKind.PROPOSE_FINISH, rationale="I think we are done"
                )
            )
        ]
        * 8
    )


def _content_model(
    action: str, *, produces: tuple[tuple[str, str], ...] = ()
) -> ScriptedModelAdapter:
    """A model that supplies an action for the step it was asked to serve."""
    return ScriptedModelAdapter(
        [
            ScriptedTurn(
                proposal=Proposal(kind=ProposalKind.TOOL_CALL, action=action, args_digest="a1"),
                produces=produces,
            )
        ]
        * 6
    )


def _input_model() -> ScriptedModelAdapter:
    """A model that asks for human input instead of serving the scheduled step (§14's row)."""
    return ScriptedModelAdapter(
        [
            ScriptedTurn(
                proposal=Proposal(
                    kind=ProposalKind.REQUEST_INPUT, rationale="I need a human decision"
                )
            )
        ]
        * 4
    )


def _run(core: FakeCore, *, adapter=None, effects=None, max_turns: int = 4, run_id: str = "r37"):
    """Run the production loop; return `(tool_adapter, result, log, core)`.

    The instrument for every control here is the seam, not the Runtime's prose:

      - `core.state.finish_proposals` — the **CoreClient's own record** of the completion
        proposals it received. "Did the Runtime open a completion transaction?" is measured here
        (§19), never inferred from the log.
      - `tool.invocations` — the bodies the **Broker actually handed to the world**. §15/§16's
        question ("does the step reach the Broker?") is answered here; reading the Runtime log
        instead would answer "what does the Runtime say it did", which is what §17 warns against.
    """
    loop, tool, _reg = build_loop(
        core=core,
        adapter=adapter or _insisting_model(),
        effects=effects or {},
        config=SchedulerConfig(max_turns=max_turns),
    )
    result = loop.run(spec_ref="spec-r37", run_id=run_id, start_wall_time=0.0)
    return tool, result, loop.last_log, core


def _scheduler_steps(log) -> list[str]:
    return [
        e.entry.detail
        for e in log.entries
        if e.entry.kind is RuntimeEventKind.SCHEDULER_CHOICE
    ]


def _model_turns(log) -> list[str]:
    return [e.entry.detail for e in log.entries if e.entry.kind is RuntimeEventKind.MODEL_TURN]


def _finish_operations(log) -> list[str]:
    """Entries that mean *the Runtime issued the PROPOSE_FINISH operation* (§24)."""
    return [
        e.entry.detail for e in log.entries if e.entry.kind is RuntimeEventKind.FINISH_PROPOSED
    ]


def _core_finish_calls(core: FakeCore) -> int:
    return len(core.state.finish_proposals)


def _tools_dispatched(tool) -> list[str]:
    return [i.tool_id for i in tool.invocations]


# ======================================================================================
# §5 A-D, §18 — the bypass is closed for every blocking Core-origin term
# ======================================================================================


def test_green_a_a_failed_gate_at_core_does_not_let_the_model_open_a_finish_transaction():
    """GREEN (was RED at `b4e8663`): FAILED_GATE -> Scheduler REPAIR -> model emits finish.

    RED reading, measured: the Scheduler chose `REPAIR because FAILED_GATE:Tests Gate`, the model
    emitted `PROPOSE_FINISH`, and the Runtime issued the completion operation anyway —
    `Core.propose_finish` call count **1**. Because the R3 fixture binds a failed gate without also
    requiring evidence, Core *accepted* it in a single turn; that is §6's distinction in one line —
    not a false-DONE (Core decided, and its refusal set was empty) but a Runtime operation the
    Scheduler did not choose.

    GREEN: zero completion transactions, the model's claim recorded as a model fact, and the run
    terminated by the Scheduler's own machinery.
    """
    core = FakeCore.with_failed_gate("Tests Gate")
    _tool, result, log, core = _run(core)

    assert _scheduler_steps(log)[0].startswith("step=REPAIR"), _scheduler_steps(log)
    assert _core_finish_calls(core) == 0, (
        f"the Scheduler chose REPAIR because Core reported a failed gate, and "
        f"{_core_finish_calls(core)} completion transactions were opened anyway. §8: the Runtime "
        f"may issue PROPOSE_FINISH only when the current Scheduler decision is "
        f"StepKind.PROPOSE_FINISH."
    )
    assert _finish_operations(log) == [], (
        "no FINISH_PROPOSED entry may exist: §24 reserves that kind for proposals the Runtime "
        "actually sent"
    )
    assert result.core_accepted is False
    assert result.finish_attempts == 0


def test_green_b_refused_evidence_does_not_let_the_model_open_a_finish_transaction():
    """GREEN (was RED at `b4e8663`): INADMISSIBLE_EVIDENCE -> REPAIR -> model emits finish.

    RED reading, measured: 1 `Core.propose_finish` call while Core's own projection said evidence
    had been **refused**. §29: a refused tool call is a deficit, not proof — and it must not become
    a completion transaction because the model asked for one.
    """
    core = FakeCore.with_inadmissible_evidence("ev-stale-1")
    _tool, _result, log, core = _run(core)

    assert _scheduler_steps(log)[0].startswith("step=REPAIR"), _scheduler_steps(log)
    assert _core_finish_calls(core) == 0, (
        f"Core refused evidence as inadmissible, the Scheduler chose REPAIR, and "
        f"{_core_finish_calls(core)} finish proposal(s) still reached Core (§8, §29)."
    )


def test_green_c_an_unavailable_gate_does_not_let_the_model_open_a_finish_transaction():
    """GREEN (was RED at `b4e8663`): UNAVAILABLE_GATE -> OBSERVE -> model emits finish.

    RED reading, measured: 1 `Core.propose_finish` call while Core reported a required gate
    UNAVAILABLE. §28 forbids reading an unavailable gate as a pass; §17 forbids OBSERVE being a
    label the model can override.
    """
    core = FakeCore.with_unavailable_gate("Typecheck Gate")
    _tool, _result, log, core = _run(core)

    assert _scheduler_steps(log)[0].startswith("step=OBSERVE"), _scheduler_steps(log)
    assert _core_finish_calls(core) == 0, (
        f"Core reported a required gate UNAVAILABLE, the Scheduler chose OBSERVE, and "
        f"{_core_finish_calls(core)} finish proposal(s) reached Core (§28)."
    )


def test_green_d_an_open_obligation_does_not_let_the_model_open_a_finish_transaction():
    """GREEN (was RED at `b4e8663`): OPEN_OBLIGATION -> EXECUTE -> model emits finish.

    RED reading, measured: **4** completion transactions (budget-bounded at `max_turns=4`) while
    Core reported an open obligation and the model supplied no content for the EXECUTE step. This
    is the most common case and the one §11 rules on: a proposal that does not satisfy the
    scheduled step is recorded and advanced, not executed.
    """
    core = FakeCore.accepting_after({("C-1", "ev-1")}, permit_every_binding=True)
    _tool, result, log, core = _run(core, max_turns=4)

    assert _scheduler_steps(log)[0].startswith("step=EXECUTE"), _scheduler_steps(log)
    assert _core_finish_calls(core) == 0, (
        f"Core reported an open obligation, the Scheduler chose EXECUTE, and "
        f"{_core_finish_calls(core)} completion transactions were opened. §11."
    )
    assert result.core_accepted is False


def test_green_e_no_blocking_core_term_can_be_bypassed_by_a_model_finish():
    """GREEN (§18): the composed control — every blocking Core-origin term R3 consumes.

    §18 requires the control to be *composed*: derive the Frontier, obtain the Scheduler decision,
    feed a hostile model proposal, inspect the effective operation. One row per blocking term, so a
    fix that only covered the failed-gate path (the kind §21's B15 layer-1 names) could not pass.
    """
    cases = {
        "FAILED_GATE": FakeCore.with_failed_gate("Tests Gate"),
        "INADMISSIBLE_EVIDENCE": FakeCore.with_inadmissible_evidence("ev-stale-1"),
        "UNAVAILABLE_GATE": FakeCore.with_unavailable_gate("Typecheck Gate"),
        "OPEN_OBLIGATION": FakeCore.accepting_after({("C-1", "ev-1")}, permit_every_binding=True),
    }
    report: dict[str, tuple[str, int]] = {}
    for name, core in cases.items():
        _tool, _result, log, core = _run(core, max_turns=4)
        steps = _scheduler_steps(log)
        assert steps, f"{name}: a blocking deficit must produce at least one scheduled step"
        report[name] = (steps[0], _core_finish_calls(core))

    offenders = {name: r for name, r in report.items() if r[1] != 0}
    assert not offenders, (
        f"a model-emitted PROPOSE_FINISH reached Core while a Core-origin blocking deficit was "
        f"visible: {offenders}. Reading (first Scheduler step, Core finish calls): {report}"
    )

    # The fifth blocking term, asserted separately because its expected reading differs in a way
    # that matters: the Scheduler asks the human *itself*, before any model turn. That is the
    # positive half of this control — it proves the loop can decline to consult the model, and
    # therefore that a row which consults it and then follows it was a defect rather than a
    # missing mechanism.
    core = FakeCore.requiring_human()
    _tool, result, log, core = _run(core)
    assert _scheduler_steps(log) == [], (
        "with a pending human requirement the Scheduler's AskHuman outcome is terminal, so no "
        "model turn occurs; a scheduled step here would mean the Scheduler deferred to the model"
    )
    assert result.outcome is RunOutcome.ASKED_HUMAN
    assert _core_finish_calls(core) == 0


# ======================================================================================
# §15/§16/§17 — the larger defect: REPAIR and OBSERVE must be executable
# ======================================================================================


def test_green_f_repair_reaches_the_broker():
    """GREEN (was RED at `b4e8663`): REPAIR is an executable step, not a label.

    §15: *"As part of the audit, prove one thing explicitly: when Scheduler chooses REPAIR, the
    Runtime has a real path by which the model's repair proposal can become an authorised Broker
    action ... If REPAIR is only: a label in Scheduler history and never reaches Broker: STOP."*

    RED reading, measured: the Scheduler chose `REPAIR because FAILED_GATE:Tests Gate`, the model
    supplied the repair action `fix`, and `tool.invocations == []` — the Broker was never consulted.
    The dispatch site was guarded on `EXECUTE` alone, so REPAIR and OBSERVE were control-flow labels
    with no executable meaning: §17's *"observationally-correct dashboard, not a control plane"*.

    GREEN: the repair action is dispatched through the same single Broker path as any other action —
    resolved, authorised by Core, STARTED, invoked, settled. §15's audit condition holds, and this
    is what makes §26's production-path B3 sequence buildable at all.
    """
    core = FakeCore.with_failed_gate("Tests Gate")
    tool, _result, log, core = _run(
        core,
        adapter=_content_model("fix", produces=(("C-1", "ev-1"),)),
        effects={"fix": (("C-1", "ev-1"),)},
        max_turns=4,
    )

    assert _scheduler_steps(log)[0].startswith("step=REPAIR"), _scheduler_steps(log)
    dispatched = _tools_dispatched(tool)
    assert dispatched, (
        "the Scheduler chose REPAIR, the model supplied the repair action `fix`, and the Broker "
        "was never consulted — REPAIR has no executable meaning (§15)."
    )
    assert set(dispatched) == {"fix"}, dispatched
    assert _core_finish_calls(core) == 0, (
        "the repair path must not open a completion transaction on the way"
    )


def test_green_g_observe_reaches_the_broker():
    """GREEN (was RED at `b4e8663`): OBSERVE is an executable step, not a label.

    §16: *"Scheduler chooses OBSERVE — does production Runtime have a concrete observation-seeking
    path? If OBSERVE is only a control-flow label with no executable meaning: STOP and report."*

    RED reading, measured: the Scheduler chose `OBSERVE because UNAVAILABLE_GATE:Typecheck Gate`,
    the model supplied the probe action `probe`, and `tool.invocations == []`. So an unavailable
    gate could not be *investigated* by any production path — the Runtime could only keep observing
    in the abstract, which is not an executable meaning.

    GREEN: the observation-seeking action reaches the Broker exactly as an EXECUTE does.
    """
    core = FakeCore.with_unavailable_gate("Typecheck Gate")
    tool, _result, log, core = _run(
        core,
        adapter=_content_model("probe", produces=(("C-1", "ev-1"),)),
        effects={"probe": (("C-1", "ev-1"),)},
        max_turns=4,
    )

    assert _scheduler_steps(log)[0].startswith("step=OBSERVE"), _scheduler_steps(log)
    dispatched = _tools_dispatched(tool)
    assert dispatched, (
        "the Scheduler chose OBSERVE, the model supplied a tool action, and no dispatch occurred — "
        "OBSERVE has no executable semantics (§16)."
    )
    assert set(dispatched) == {"probe"}, dispatched


def test_the_repair_dispatch_is_bounded_by_the_existing_convergence_machinery():
    """§12 — an executable REPAIR must not become a second bound, and must not spin forever.

    Making REPAIR executable newly exposes a property of the *existing* churn detector: it excludes
    `REPAIR` entries from its counter on purpose (`Scheduler._repeated_step`: *"an interleaved repair
    is evidence, not a reset"*). So a Scheduler that keeps choosing REPAIR on unchanged proof state —
    Core keeps reporting the failed gate — is bounded here by the single declared `max_turns` bound
    rather than by `repeated_step_limit`.

    This control pins the *bounded* property rather than a count: the run must terminate within the
    budget, its termination must be one of the Scheduler's own typed reasons, and dispatch count must
    not exceed the budget. The count is reported so the behaviour is legible:

        max_turns=2 -> 2 dispatches    max_turns=4 -> 4 dispatches

    Recorded as residual `R3.7-OBS-1` in `docs/r3.7/R3.7-HARDENING-RECORD.md`: the effective
    convergence bound for repeated repairs is `max_turns`, and the register's entry 13 already names
    "make churn a frontier fact" as the better design, for R4.
    """
    for max_turns in (2, 4):
        core = FakeCore.with_failed_gate("Tests Gate")
        tool, result, _log, _core = _run(
            core,
            adapter=_content_model("fix", produces=(("C-1", "ev-1"),)),
            effects={"fix": (("C-1", "ev-1"),)},
            max_turns=max_turns,
            run_id=f"r37-bound-{max_turns}",
        )
        assert len(_tools_dispatched(tool)) <= max_turns, (
            f"a repeated repair dispatched {len(_tools_dispatched(tool))} times within a budget of "
            f"{max_turns} — an unregistered second bound, or an unbounded dispatch loop"
        )
        assert result.turns <= max_turns
        assert any(
            marker in result.termination_reason
            for marker in ("BUDGET_EXHAUSTED", "no convergence", "PENDING_HUMAN")
        ), f"the run stopped for an unregistered reason: {result.termination_reason!r}"


# ======================================================================================
# §20 — the positive control: the rule is scheduler-conditioned, not finish-disabled
# ======================================================================================


def test_green_h_the_clean_frontier_still_permits_a_scheduled_finish():
    """GREEN at the RED commit and green now — the half a naive fix would break.

    §20: *"Do not make the guard so strong that finish can never happen."* With a complete Core view
    showing no blocking deficit the Scheduler chooses PROPOSE_FINISH, and the model's finish
    proposal reaches Core — twice, which is B1's handshake: the first proposal carries no refs
    because the signed ABI does not disclose the admitted pairing, Core answers
    `MORE_EVIDENCE_REQUIRED` and names the pair, and the compliant re-proposal is accepted.

    Written in the RED commit deliberately: had it failed there, the fix would have been too strong
    and the failure would have said so.
    """
    core = FakeCore.accepting_after({("C-1", "ev-1")}, permit_every_binding=True)
    adapter = ScriptedModelAdapter(
        [
            ScriptedTurn(
                proposal=Proposal(kind=ProposalKind.TOOL_CALL, action="edit", args_digest="a1"),
                produces=(("C-1", "ev-1"),),
            ),
            ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done")),
            ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done")),
        ]
    )
    tool, result, log, core = _run(
        core,
        adapter=adapter,
        effects={"edit": (("C-1", "ev-1"),)},
        max_turns=6,
        run_id="r37-clean",
    )

    steps = _scheduler_steps(log)
    assert any(s.startswith("step=PROPOSE_FINISH") for s in steps), steps
    assert _core_finish_calls(core) == 2, (
        f"the Frontier became clean and the Scheduler chose PROPOSE_FINISH, so the completion "
        f"handshake must run; got {_core_finish_calls(core)} Core calls. A zero here would mean the "
        f"R3.7 rule had become a ban rather than a condition (§20)."
    )
    assert result.outcome is RunOutcome.CORE_DECIDED
    assert result.core_accepted is True
    assert _tools_dispatched(tool) == ["edit"]


# ======================================================================================
# §9/§23/§24/§25 — the model's claim stays observable, and stays a claim
# ======================================================================================


def test_green_the_model_claim_is_recorded_and_is_not_the_operation():
    """GREEN (§9 + §24): *"recording a model claim != executing PROPOSE_FINISH"*.

    §9 forbids silently discarding the model's claim: it is useful for churn, observability,
    false-finish metrics and B15. §24 fixes *where* it goes: under `MODEL_TURN`, never under
    `FINISH_PROPOSED`, because R3.6 split "the Runtime proposed" from "Core answered" and
    re-conflating them is exactly the defect R3.6 repaired.
    """
    core = FakeCore.with_failed_gate("Tests Gate")
    _tool, _result, log, core = _run(core, max_turns=4)

    model_turns = _model_turns(log)
    assert model_turns, "the model's turn must leave a trace"
    assert all("PROPOSE_FINISH" in d for d in model_turns), model_turns
    assert all("FINISH_NOT_SCHEDULED" in d for d in model_turns), (
        f"the suppressed claim must be recorded canonically as FINISH_NOT_SCHEDULED so the fact is "
        f"recomputable from the log; got {model_turns}"
    )
    assert all("step=REPAIR" in d for d in model_turns), (
        f"the record must name the step the Scheduler actually chose; got {model_turns}"
    )
    # And the other direction: nothing recorded the claim as an operation.
    assert _finish_operations(log) == []
    assert _core_finish_calls(core) == 0


def test_green_finish_proposals_counts_operations_not_utterances():
    """GREEN (§25): the metric follows the real operation.

    §25: *"`finish_proposals` metric counts `FINISH_PROPOSED`. It must count actual Runtime->Core
    proposals, not model utterances. If R3.7 suppression causes the metric to drop: that is
    correct."* Before R3.7 the metric rose precisely when the boundary was being bypassed, which is
    the worst possible direction for an instrument to move.
    """
    blocked = FakeCore.with_failed_gate("Tests Gate")
    _tool, _result, log, _core = _run(blocked, max_turns=4)
    metric = proof_state_metrics(log)["finish_proposals"]
    assert metric.origin is MetricOrigin.MEASURED, (
        "the log is non-empty, so the metric is measured rather than vacuous"
    )
    assert metric.value == 0.0, (
        f"a model that claimed finish on every turn while the Scheduler chose REPAIR produced "
        f"{metric.render()}; the metric must count operations, and no operation happened (§25)"
    )

    # The other half: when the operation *does* happen the metric counts it, so a metric
    # hard-wired to zero would fail here.
    clean = FakeCore.accepting_after({("C-1", "ev-1")}, permit_every_binding=True)
    adapter = ScriptedModelAdapter(
        [
            ScriptedTurn(
                proposal=Proposal(kind=ProposalKind.TOOL_CALL, action="edit", args_digest="a1"),
                produces=(("C-1", "ev-1"),),
            ),
            ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done")),
            ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done")),
        ]
    )
    _tool, _result, log2, _core = _run(
        clean,
        adapter=adapter,
        effects={"edit": (("C-1", "ev-1"),)},
        max_turns=6,
        run_id="r37-metric-clean",
    )
    assert proof_state_metrics(log2)["finish_proposals"].value == 2.0


def test_r37_the_language_is_scheduled_not_denied():
    """§23 — *"It may NOT decide 'finish is invalid.' Preferred: FINISH_NOT_SCHEDULED, not
    FINISH_DENIED."*

    Core is the only party that denies or accepts completion, so the Runtime's vocabulary must not
    acquire a denial it has no authority to make. The check is on the production package's
    *vocabulary* — identifiers and all-caps tokens — rather than on its prose, because the way to
    get this wrong is to name a thing, not to write a sentence about it. (A prose check would flag
    this very docstring, which is a control failing on its own explanation: noise, and noise gets
    suppressed.)
    """
    import ast
    import pathlib

    banned = ("FINISH_DENIED", "FINISH_REJECTED")
    src = pathlib.Path(__file__).resolve().parents[2] / "src" / "zonghe_runtime"
    offenders: list[str] = []
    for path in sorted(src.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        vocabulary: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                vocabulary.add(node.id)
            elif isinstance(node, ast.Attribute):
                vocabulary.add(node.attr)
            elif isinstance(node, ast.FunctionDef | ast.ClassDef):
                vocabulary.add(node.name)
            elif isinstance(node, ast.keyword) and node.arg:
                vocabulary.add(node.arg)
            elif (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                # An all-caps string constant is a vocabulary token (a kind, a reason, a canonical
                # marker). A docstring that *mentions* a banned token is not one.
                and node.value.isupper()
            ):
                vocabulary.add(node.value)
        offenders += [f"{path.name}: {b}" for b in banned if b in vocabulary]

    assert not offenders, (
        f"the Runtime's control plane names a completion denial: {offenders}. §23: the Scheduler "
        f"may decline to *schedule* a proposal; only Core denies a completion."
    )

    loop_src = (src / "runtime" / "loop.py").read_text(encoding="utf-8")
    assert "FINISH_NOT_SCHEDULED" in loop_src, "the preferred token must be the one in use"


# ======================================================================================
# §14 — the proposal matrix, pinned so R4 does not inherit an accidental control model
# ======================================================================================
#
# The rows below are `docs/r3.7/R3.7-HARDENING-RECORD.md` §"proposal matrix", made executable. §14
# says only PROPOSE_FINISH dominance was mandatory in R3.7 and that the rest must be *classified*
# rather than redesigned; a classification in prose drifts, so the behaviour of every row is pinned
# here. Each row's docstring carries the classification, and the two that R3.7 repaired say so.


def test_r37_matrix_row_execute_plus_tool_call_is_dispatched():
    """Row `EXECUTE + TOOL_CALL` -> **INTENTIONAL**: the model supplies content for the step."""
    core = FakeCore.accepting_after({("C-1", "ev-1")}, permit_every_binding=True)
    tool, _result, log, _core = _run(
        core,
        adapter=_content_model("edit", produces=(("C-1", "ev-1"),)),
        effects={"edit": (("C-1", "ev-1"),)},
        max_turns=2,
    )
    assert _scheduler_steps(log)[0].startswith("step=EXECUTE"), _scheduler_steps(log)
    assert _tools_dispatched(tool) == ["edit"]


def test_r37_matrix_row_repair_plus_tool_call_is_dispatched():
    """Row `REPAIR + TOOL_CALL` -> **BUG, REPAIRED IN R3.7 (§15)**: it used to be dropped."""
    core = FakeCore.with_failed_gate("Tests Gate")
    tool, _result, log, _core = _run(
        core,
        adapter=_content_model("fix", produces=(("C-1", "ev-1"),)),
        effects={"fix": (("C-1", "ev-1"),)},
        max_turns=2,
    )
    assert _scheduler_steps(log)[0].startswith("step=REPAIR"), _scheduler_steps(log)
    assert _tools_dispatched(tool) and set(_tools_dispatched(tool)) == {"fix"}, (
        f"the repair action must reach the Broker; got {_tools_dispatched(tool)}"
    )


def test_r37_matrix_row_observe_plus_tool_call_is_dispatched():
    """Row `OBSERVE + TOOL_CALL` -> **BUG, REPAIRED IN R3.7 (§16)**: it used to be dropped."""
    core = FakeCore.with_unavailable_gate("Typecheck Gate")
    tool, _result, log, _core = _run(
        core,
        adapter=_content_model("probe", produces=(("C-1", "ev-1"),)),
        effects={"probe": (("C-1", "ev-1"),)},
        max_turns=2,
    )
    assert _scheduler_steps(log)[0].startswith("step=OBSERVE"), _scheduler_steps(log)
    assert _tools_dispatched(tool) and set(_tools_dispatched(tool)) == {"probe"}, (
        f"the observation-seeking action must reach the Broker; got {_tools_dispatched(tool)}"
    )


def test_r37_matrix_row_finish_claim_under_each_action_consuming_step_is_recorded_not_executed():
    """Rows `EXECUTE|REPAIR|OBSERVE + PROPOSE_FINISH` -> **BUG, REPAIRED IN R3.7 (§8)**.

    One control for the three rows, because the property is one property: the model's claim is
    recorded and no operation is issued. Asserting it three times over three fixtures is what makes
    the fix's scope legible — it is not specific to the failed-gate path.
    """
    fixtures = {
        "EXECUTE": FakeCore.accepting_after({("C-1", "ev-1")}, permit_every_binding=True),
        "REPAIR": FakeCore.with_failed_gate("Tests Gate"),
        "OBSERVE": FakeCore.with_unavailable_gate("Typecheck Gate"),
    }
    readings: dict[str, tuple[str, int, list[str]]] = {}
    for expected_step, core in fixtures.items():
        _tool, _result, log, core = _run(core, max_turns=3)
        steps = _scheduler_steps(log)
        assert steps[0].startswith(f"step={expected_step}"), steps
        readings[expected_step] = (
            steps[0],
            _core_finish_calls(core),
            _model_turns(log),
        )

    for expected_step, (step, calls, claims) in readings.items():
        assert calls == 0, f"{expected_step}: {calls} completion transactions opened; §8"
        assert claims and all("FINISH_NOT_SCHEDULED" in c for c in claims), (
            f"{expected_step}: the model's claim was not recorded canonically: {claims}"
        )


def test_r37_matrix_row_finish_scheduled_plus_tool_call_issues_the_finish():
    """Row `PROPOSE_FINISH + TOOL_CALL` -> **SAFE (content mismatch)**.

    The Scheduler scheduled a proposal because the Frontier is clean, and the model replied with a
    tool action instead of agreeing. The Runtime issues the scheduled operation and the tool call is
    dropped — recorded here because it is the mirror of the defect R3.7 repaired and it is *not* one:
    the Scheduler's decision stands, the model's content simply did not apply to it, and the model's
    proposal is still on the log under `MODEL_TURN`. R4 may want a content-mismatch signal; the
    point of pinning it is that R4 inherits a measured behaviour rather than an accident.
    """
    core = FakeCore.accepting_after(set(), permit_every_binding=True)
    tool, result, log, core = _run(
        core,
        adapter=_content_model("edit", produces=(("C-1", "ev-1"),)),
        effects={"edit": (("C-1", "ev-1"),)},
        max_turns=2,
    )
    assert _scheduler_steps(log)[0].startswith("step=PROPOSE_FINISH"), _scheduler_steps(log)
    assert _core_finish_calls(core) == 1, (
        "the Scheduler scheduled PROPOSE_FINISH on a clean Frontier; the operation must issue"
    )
    assert _tools_dispatched(tool) == [], (
        "a tool action is not content for a PROPOSE_FINISH step, so it must not be dispatched"
    )
    assert any("TOOL_CALL" in d for d in _model_turns(log)), (
        "the dropped tool call must remain visible as the model's proposal (§9's principle applied "
        "to content rather than to a claim)"
    )
    assert result.core_accepted is True


def test_r37_matrix_row_model_requests_input_under_a_non_human_step_reaches_the_human():
    """Row `EXECUTE + REQUEST_INPUT` -> **SAFE_BUT_UNSPECIFIED, R4 OWNS IT (§14)**.

    The model asks for a human while the Scheduler scheduled EXECUTE. The run ends `ASKED_HUMAN`:
    a typed non-success, so it cannot become a completion and is not the
    `PROOF_STATE_SCHEDULER_BYPASS` class. It *is* a model-replaces-the-served-step case in §7's
    sense, which is why it is classified rather than described as intentional.

    §14 says only `PROPOSE_FINISH` dominance is mandatory in R3.7, and §15/§16's gate clause is about
    REPAIR/OBSERVE *executability* rather than about this. So the behaviour is pinned as measured, and
    R4 inherits an explicit decision to make instead of an implicit one.
    """
    core = FakeCore.accepting_after({("C-1", "ev-1")}, permit_every_binding=True)
    _tool, result, log, core = _run(core, adapter=_input_model(), max_turns=3)

    assert _scheduler_steps(log)[0].startswith("step=EXECUTE"), _scheduler_steps(log)
    assert result.outcome is RunOutcome.ASKED_HUMAN, (
        f"the model's REQUEST_INPUT produced {result.outcome.value!r}; this row is recorded as "
        f"SAFE_BUT_UNSPECIFIED (§14) and changing it is R4's decision, so the current behaviour is "
        f"pinned deliberately rather than left to drift"
    )
    assert result.core_accepted is False
    assert _core_finish_calls(core) == 0


def test_r37_matrix_row_the_scheduler_never_chooses_delegate_or_ask_human_as_a_step():
    """Rows `DELEGATE` and `ASK_HUMAN` -> **OUT_OF_SCOPE**: neither is a schedulable Step.

    `ASK_HUMAN` is reached as the Scheduler's terminal `AskHuman` outcome (rule 3, handled before the
    model is consulted); `DELEGATE` has no rule at all — `08-SUBAGENT-MODEL.md` owns delegation and
    R4+ owns its implementation. Swept over every R3 fixture so the claim is measured rather than
    read off the source.
    """
    views = {
        "clean": CoreFactView(),
        "obligation": CoreFactView(open_obligations=("C-1::ev-1",)),
        "criterion": CoreFactView(unproven_criteria=("C-1",)),
        "inadmissible": CoreFactView(inadmissible_evidence_ids=("ev-1",)),
        "failed_gate": CoreFactView(failed_gates=("Tests Gate",)),
        "unavailable_gate": CoreFactView(unavailable_gates=("Typecheck Gate",)),
        "human": CoreFactView(pending_human_requirements=("human:approve",)),
        "incomplete": CoreFactView(unproven_criteria=("C-1",)),
    }
    scheduler = Scheduler(config=SchedulerConfig())
    for name, view in views.items():
        log = ExecutionLog(run_id=f"r37-matrix-{name}", start_wall_time=0.0)
        frontier = derive_frontier(
            log=log,
            core_view=view,
            authority=None,
            authoritative_epoch=0,
            unavailable_projections=() if name != "incomplete" else ("OBLIGATIONS",),
        )
        for turn in range(3):
            outcome = scheduler.decide(frontier=frontier, turn=turn, recent_steps=())
            if isinstance(outcome, Step):
                assert outcome.kind not in {StepKind.DELEGATE, StepKind.ASK_HUMAN}, (
                    f"{name}: the Scheduler returned Step({outcome.kind.value}); that row of the "
                    f"matrix is OUT_OF_SCOPE because the kind is not schedulable, and this control "
                    f"is what keeps that claim true"
                )
            else:
                assert isinstance(outcome, (AskHuman, Terminate)), (
                    f"{name}: unexpected outcome type {type(outcome).__name__}"
                )


# ======================================================================================
# §22/§34 — the removal proof: put the pre-R3.7 rule back and the bypass must return
# ======================================================================================


def test_r37_the_rule_can_go_red(monkeypatch) -> None:
    """§22: *"deliberately bypass the Scheduler and route model finish directly. The new control
    must go RED."* §34: *"If sabotage does not change the path: control is wrong. Fix the control
    first."*

    The sabotage restores exactly the pre-R3.7 rule — a model finish replaces the scheduled step —
    by replacing `RuntimeLoop._served_step`, the single place the two are related. It must make the
    bypass reappear at the ABI seam. If it did not, the controls above would be asserting something
    other than what the rule does.

    This is the same class of proof as R3's deliberate-removal controls, and it is why the rule is a
    method rather than an inline expression: a sabotage of prose is not a sabotage.
    """
    from zonghe_runtime.runtime.loop import RuntimeLoop

    # Sanity, with the R3.7 rule in place: no operation reaches Core.
    core = FakeCore.with_failed_gate("Tests Gate")
    _tool, _result, log, core = _run(core, max_turns=4, run_id="r37-sabotage-baseline")
    assert _scheduler_steps(log)[0].startswith("step=REPAIR")
    assert _core_finish_calls(core) == 0, "premise: the rule is the one holding"

    # THE SABOTAGE — the pre-R3.7 rule, verbatim in effect:
    #   `effective = outcome.kind; if effective is not PROPOSE_FINISH and classified is
    #    PROPOSE_FINISH: effective = PROPOSE_FINISH`
    def pre_r37_served_step(self, *, scheduled, classified):  # type: ignore[no-untyped-def]
        if classified is StepKind.PROPOSE_FINISH and scheduled is not StepKind.PROPOSE_FINISH:
            return StepKind.PROPOSE_FINISH
        if classified is StepKind.ASK_HUMAN and scheduled is not StepKind.ASK_HUMAN:
            return StepKind.ASK_HUMAN
        return scheduled

    monkeypatch.setattr(RuntimeLoop, "_served_step", pre_r37_served_step, raising=True)

    core2 = FakeCore.with_failed_gate("Tests Gate")
    _tool2, _result2, _log2, core2 = _run(core2, max_turns=4, run_id="r37-sabotage")
    assert _core_finish_calls(core2) >= 1, (
        "SABOTAGE DID NOT GO RED: with the pre-R3.7 rule restored, a blocking Core-origin deficit "
        "plus a model finish still produced no completion transaction. The control is therefore "
        "not measuring the rule (§34: fix the control before trusting it)."
    )

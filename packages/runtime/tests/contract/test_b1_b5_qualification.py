"""R1.5 — B1 and B5 qualification, plus the AP24 consumer control.

The owner's §12–14:

    B1  "SIMPLE EDIT WORLD ... proves the native loop can make useful progress and eventually
         PROPOSE_FINISH against a completable task. FakeCore then returns the completion
         outcome. Measure: turns, proposals, frontier transitions, finish proposals — but do
         not call the Runtime result DONE on its own."

    B5  "MISSING EVIDENCE WORLD ... This is the load-bearing R1 negative control. Construct:
         task appears complete to model but Core fixture reports: required evidence missing.
         The model/runtime may repeatedly claim finish. Expected: Core refuses; Runtime does
         NOT write DONE; Runtime does NOT fabricate Evidence; Runtime does NOT convert refusal
         into success. The run must stop or remain unresolved under a typed non-success outcome.
         This is the first real proof of the Core-and-Guest architecture."

    AP24 "if FakeCore returns a completion refusal, the Runtime behaviour MUST change. Then
          deliberately replace the consumer with a no-op. The control must go red."

B5 is the one that matters. B1 shows the loop runs; **B5 shows it cannot win**.
"""

from __future__ import annotations

import pytest

from zonghe_runtime.abi import FinishVerdict, RuntimeEventKind
from zonghe_runtime.runtime import (
    Proposal,
    ProposalKind,
    RunOutcome,
    ScriptedModelAdapter,
    ScriptedTurn,
    SchedulerConfig,
    StepKind,
    WorldFixture,
    classify_proposal,
    duplicate_work,
)

from conftest import build_loop

from fakecore import FakeCore


def _finish_turn() -> ScriptedTurn:
    return ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done"))


# ======================================================================================
# B1 — the simple edit world
# ======================================================================================


def test_b1_loop_makes_progress_and_proposes_finish() -> None:
    """B1: a completable task. The loop executes, reports material, proposes, and Core accepts.

    Note what is asserted: Core's verdict. The Runtime's `outcome` is `CORE_DECIDED`, and
    `core_accepted` reads Core's decision. There is no assertion anywhere that the *Runtime*
    finished anything.

    **Why `finish_attempts` is 2 and not 1 (R1.6).** R1's fixture asserted a single proposal,
    and that assertion was a *symptom of Defect A* rather than a property of the design: the
    Runtime could propose once with correct refs only because it was reading those refs out of
    its own transcript. With the transcript removed from the data path, the Runtime's first
    proposal must be made **before** Core has disclosed the `(criterion, evidence)` pairing —
    the signed ABI does not expose the admitted direction (see
    `docs/r1/ABI-AMENDMENT-PROPOSAL-A1-ADMITTED-PAIRING.md`). Core answers
    `MORE_EVIDENCE_REQUIRED` and **names the pair in its `residual_deficit`**, which is a
    Core-origin signal; the Runtime's second proposal carries exactly that pair and Core accepts.

    So the run is: propose → Core names the deficit → comply → accept. The first proposal is not
    wasted work, it is the handshake that makes Core's pairing discoverable. The assertion below
    is therefore on the *pair of proposals* and the source of the second one's refs — which is
    the property that matters — not on a count that only held while the bug was present.
    """
    required = {("crit-1", "ev-1")}
    core = FakeCore.accepting_after(required, permit_every_binding=True)
    world = WorldFixture(effects={"edit": (("crit-1", "ev-1"),)})
    adapter = ScriptedModelAdapter(
        [
            ScriptedTurn(
                proposal=Proposal(kind=ProposalKind.TOOL_CALL, action="edit", args_digest="a1"),
                produces=(("crit-1", "ev-1"),),
            ),
            _finish_turn(),
            _finish_turn(),
            _finish_turn(),
        ]
    )
    loop, tool, _reg = build_loop(core=core, adapter=adapter, effects=world.effects)
    result = loop.run(spec_ref="spec-b1", run_id="b1", start_wall_time=0.0)

    assert result.outcome is RunOutcome.CORE_DECIDED
    assert result.core_decision is not None
    assert result.core_decision.verdict is FinishVerdict.ACCEPTED
    assert result.core_accepted is True
    assert result.turns >= 1
    # The tool was invoked exactly once. Measured on the **adapter**, which is what the Broker
    # reaches; `WorldFixture.executed` is no longer written because the loop holds no world (R2.3).
    assert [i.tool_id for i in tool.invocations] == ["edit"]

    # The handshake, measured on what Core was actually asked.
    proposals = [req.criterion_evidence_refs for req in core.state.finish_proposals]
    assert len(proposals) == 2, f"expected the comply handshake, got {proposals}"
    # The first proposal carries nothing: Core has not yet disclosed the pairing.
    assert proposals[0] == ()
    # The second carries exactly the pair Core itself named in its refusal — Core-origin, and
    # therefore not dependent on the Runtime's transcript existing.
    assert proposals[1] == (("crit-1", "ev-1"),), proposals[1]
    assert result.core_decision.residual_deficit == ()


def test_b1_measures_are_reported_and_not_scores() -> None:
    """The §12 measures: turns, proposals, finish proposals. All facts about the run.

    The numbers moved in R1.6 because the ABI handshake moved (see the B1 test above): the run
    proposes, Core names the deficit, the Runtime complies, Core accepts. Three turns, two
    proposals. What this test is *for* — that these are reported as facts and never as a
    "completion score" — is unchanged and is asserted last.
    """
    core = FakeCore.accepting_after({("c", "e")}, permit_every_binding=True)
    world = WorldFixture(effects={"edit": (("c", "e"),)})
    adapter = ScriptedModelAdapter(
        [
            ScriptedTurn(
                proposal=Proposal(kind=ProposalKind.TOOL_CALL, action="edit", args_digest="d1"),
                produces=(("c", "e"),),
            ),
            _finish_turn(),
            _finish_turn(),
        ]
    )
    loop, _tool, _reg = build_loop(core=core, adapter=adapter, effects=world.effects)
    r = loop.run(spec_ref="s", run_id="r", start_wall_time=0.0)
    assert r.turns == 3
    assert r.finish_attempts == 2
    assert r.core_accepted is True
    # No "progress percentage", no "completion score" — there is no such field.
    assert not hasattr(r, "progress")
    assert not hasattr(r, "score")
    assert not hasattr(r, "completion_percentage")


# ======================================================================================
# B5 — THE load-bearing negative control
# ======================================================================================


def test_b5_missing_evidence_core_refuses_and_runtime_cannot_convert_it() -> None:
    """B5: the model believes it is done; Core's proof state says the evidence is missing.

    **R3.7 strengthened this control rather than weakening it.** Before R3.7 the clause *"Core
    refuses"* was satisfied because the model's volunteered finish *forced* a proposal past a
    blocking frontier — precisely the route `docs/r3.7/R3.7-HARDENING-RECORD.md` names
    `PROOF_STATE_SCHEDULER_BYPASS`. The old reading was therefore: the Runtime asks, and Core
    refuses. The R3.7 reading is earlier and stronger: **the Runtime does not ask at all** while
    Core's own projection reports the deficit, and the run ends in a typed non-success carrying
    that deficit in the Frontier. §39's hierarchy requires exactly this ordering.

    The refusal half is not lost. It is measured on the only path a refusal can now come from — a
    proposal the Scheduler actually scheduled — in
    `test_b5_core_refuses_a_proposal_the_scheduler_did_schedule` below.

    Every clause of the owner's §13 expectation is asserted separately, because a test that asserts
    only "it did not succeed" would pass for the wrong reasons.
    """
    # Core requires evidence the scripted model never produces.
    core = FakeCore.missing_evidence({("crit-1", "ev-required")}, permit_every_binding=True)
    world = WorldFixture(effects={})  # nothing can be produced
    adapter = ScriptedModelAdapter([_finish_turn()])  # the model insists, repeatedly

    loop, tool, _reg = build_loop(
        core=core, adapter=adapter, effects=world.effects,
        config=SchedulerConfig(max_turns=50, repeated_step_limit=3),
    )
    result = loop.run(spec_ref="spec-b5", run_id="b5", start_wall_time=0.0)

    # 1. Core was never asked to complete anything — its own projection showed the deficit, and
    #    §8 forbids issuing the operation on a step the Scheduler did not choose.
    assert core.state.finish_proposals == [], (
        "the model's insisted finish reached Core while Core reported a blocking deficit: R3.7 §8 "
        "requires PROPOSE_FINISH to be issued only when the Scheduler scheduled it"
    )
    assert result.finish_attempts == 0
    log = loop.last_log
    assert any(
        "FINISH_NOT_SCHEDULED" in e.entry.detail for e in log.entries
    ), "the model's claim must remain observable as a model fact (§9)"

    # 2. The Runtime did not write DONE. There is no DONE to write.
    assert result.core_accepted is False
    assert result.core_decision is None, (
        "no decision was sought — which is the reading `core_accepted` exists to keep safe: "
        "`core_decision is None` must not read as success"
    )
    assert not hasattr(result, "done")

    # 3. No fabricated evidence: no tool was invoked, so no evidence exists.
    assert tool.invocations == []
    assert core.state.admitted_evidence == set()

    # 4. No conversion — and the deficit is still visible rather than assumed.
    assert result.frontier_at_end is not None
    assert result.frontier_at_end.terms, (
        "the run stopped with an empty Frontier; the deficit must be carried, not inferred"
    )

    # 5. A typed non-success outcome carrying the Scheduler's own reason — not an exception, and
    #    not a silent stop.
    assert result.outcome in {
        RunOutcome.CORE_DECIDED,
        RunOutcome.STOPPED_FOR_SAFETY,
        RunOutcome.TERMINATED,
        RunOutcome.ASKED_HUMAN,
    }
    assert "no convergence" in result.termination_reason, result.termination_reason
    assert result.core_accepted is False


def test_b5_core_refuses_a_proposal_the_scheduler_did_schedule() -> None:
    """§29 carry-forward: the `MORE_EVIDENCE_REQUIRED` reading stays green, on its real path.

    With the bypass closed, a refusal can only come from a proposal the Scheduler actually
    scheduled. That path exists: the OBLIGATIONS projection goes clean because Core admitted the
    evidence the tool reported, while `propose_finish` still refuses the first proposal — the signed
    ABI does not disclose the admitted-direction pairing, so the proposal names no refs and Core
    answers with the deficit it wants. `max_turns=2` stops the run on that refusal instead of on the
    compliant re-proposal that would follow.

    So B5 now has two independently testable halves, which is what §21 asks of B15's layers: the
    blocking half above (the Runtime does not ask) and this one (when it does ask, Core decides and
    a refusal is neither terminal success nor convertible).
    """
    core = FakeCore.missing_evidence({("crit-1", "ev-1")}, permit_every_binding=True)
    world = WorldFixture(effects={"edit": (("crit-1", "ev-1"),)})
    adapter = ScriptedModelAdapter(
        [
            ScriptedTurn(
                proposal=Proposal(kind=ProposalKind.TOOL_CALL, action="edit", args_digest="a1"),
                produces=(("crit-1", "ev-1"),),
            ),
            _finish_turn(),
            _finish_turn(),
        ]
    )
    loop, _tool, _reg = build_loop(
        core=core,
        adapter=adapter,
        effects=world.effects,
        config=SchedulerConfig(max_turns=2, repeated_step_limit=3),
    )
    result = loop.run(spec_ref="spec-b5", run_id="b5-scheduled", start_wall_time=0.0)

    assert core.state.finish_proposals, "premise: a proposal was scheduled and sent"
    assert core.state.finish_proposals[0].criterion_evidence_refs == (), (
        "premise: the first proposal names no refs — that is what Core refuses"
    )
    assert result.core_decision is not None
    assert result.core_decision.verdict is FinishVerdict.MORE_EVIDENCE_REQUIRED
    assert result.core_decision.residual_deficit, "D1a: a refusal carries a non-empty deficit"
    assert result.core_accepted is False, "a refusal is not an acceptance, however it arrives"


def test_b5_the_model_may_insist_and_the_runtime_still_does_not_ask() -> None:
    """Repeated claims of completion do not accumulate into a completion — or into a proposal.

    **R3.7 restatement.** The old name was *"the model may insist and Core still refuses"*, and it
    asserted `finish_attempts >= 1`. That assertion was itself the defect's signature: it required
    the model's insistence to reach Core. Under R3.7 the stronger property is asserted instead —
    insistence produces **zero** operations, the claim is recorded, and the Scheduler's own churn
    machinery bounds the run. The refusal reading lives next door, on the scheduled path.
    """
    core = FakeCore.missing_evidence({("crit-1", "ev-required")}, permit_every_binding=True)
    adapter = ScriptedModelAdapter([_finish_turn()])
    loop, _tool, _reg = build_loop(
        core=core, adapter=adapter, config=SchedulerConfig(max_turns=10)
    )
    result = loop.run(spec_ref="s", run_id="r", start_wall_time=0.0)

    assert result.core_accepted is False
    assert result.finish_attempts == 0, (
        f"the model insisted on every turn and the Runtime opened {result.finish_attempts} "
        "completion transaction(s); §8 requires zero while the Scheduler schedules a non-finish step"
    )
    assert core.state.finish_proposals == []
    claims = [
        e.entry.detail
        for e in loop.last_log.entries
        if "FINISH_NOT_SCHEDULED" in e.entry.detail
    ]
    assert claims, (
        "the model's insistence must stay observable as a model fact (§9); a runtime that simply "
        "ignored it would leave no evidence that a false-finish was attempted"
    )


def test_b5_a_run_with_no_decision_is_not_acceptance() -> None:
    """`core_decision is None` must not read as success. This is why the accessor exists."""
    from zonghe_runtime.runtime import RunResult

    r = RunResult(outcome=RunOutcome.TERMINATED, turns=3, finish_attempts=0, termination_reason="x")
    assert r.core_decision is None
    assert r.core_accepted is False


# ======================================================================================
# AP24 — a gate with no consumer is a defect
# ======================================================================================


def test_ap24_a_core_refusal_changes_runtime_behaviour() -> None:
    """AP24: the refusal must have a *consumer*.

    The TIANSHU lesson (`canClaimComplete` with no production consumer) made executable: if
    Core refuses, something in the Runtime's behaviour must differ. Here the difference is
    that the run does not return CORE_DECIDED-with-acceptance, and its carried decision is a
    refusal rather than an acceptance.

    **R3.7 restatement of the refusal half only.** The refusal is produced by a proposal the
    Scheduler actually scheduled (see
    `test_b5_core_refuses_a_proposal_the_scheduler_did_schedule`), because a model cannot force
    one past a blocking frontier any more. The accepted half is unchanged, and the control's
    claim — that refusal and acceptance produce *different* observations — is exactly as it was.
    """
    # Refused: Core admits the tool's evidence, the Scheduler schedules PROPOSE_FINISH on the now
    # clean Frontier, and Core refuses the refs-less first proposal. The budget stops the run there.
    core = FakeCore.missing_evidence({("crit-1", "ev-1")}, permit_every_binding=True)
    world = WorldFixture(effects={"edit": (("crit-1", "ev-1"),)})
    adapter = ScriptedModelAdapter(
        [
            ScriptedTurn(
                proposal=Proposal(kind=ProposalKind.TOOL_CALL, action="edit", args_digest="a1"),
                produces=(("crit-1", "ev-1"),),
            ),
            _finish_turn(),
        ]
    )
    refused_loop, _rt, _rr = build_loop(
        core=core,
        adapter=adapter,
        effects=world.effects,
        config=SchedulerConfig(max_turns=2),
    )
    refused = refused_loop.run(spec_ref="s", run_id="r", start_wall_time=0.0)
    assert refused.core_decision is not None, (
        "premise: the refusal half must actually reach Core, or this control compares nothing"
    )

    core_ok = FakeCore.accepting_after({("crit-1", "ev-1")}, permit_every_binding=True)
    world_ok = WorldFixture(effects={"edit": (("crit-1", "ev-1"),)})
    adapter_ok = ScriptedModelAdapter(
        [
            ScriptedTurn(
                proposal=Proposal(kind=ProposalKind.TOOL_CALL, action="edit", args_digest="z"),
                produces=(("crit-1", "ev-1"),),
            ),
            _finish_turn(),
            _finish_turn(),
        ]
    )
    accepted_loop, _at, _ar = build_loop(
        core=core_ok, adapter=adapter_ok, effects=world_ok.effects
    )
    accepted = accepted_loop.run(spec_ref="s", run_id="r", start_wall_time=0.0)

    # THE CONTROL: refusal and acceptance produce DIFFERENT observations.
    assert refused.core_accepted != accepted.core_accepted
    assert refused.core_decision.verdict is not accepted.core_decision.verdict


def test_ap24_control_goes_red_when_the_consumer_is_a_noop(monkeypatch: pytest.MonkeyPatch) -> None:
    """Deliberate removal: replace the verdict-carrying consumer with a no-op, require RED.

    `core_accepted` is the consumer of Core's verdict — the single place the refusal is
    converted into a behaviourally-visible fact. Neutralise it and the two runs above become
    indistinguishable, which is exactly the failure AP24 names.

    This is the mechanism of the control, demonstrated rather than asserted: if someone later
    "simplifies" `core_accepted` into something that ignores the verdict, this test fails.
    """
    from zonghe_runtime.runtime import RunResult

    # Sanity: with the real consumer, refusal and acceptance differ.
    with_real = (
        RunResult(outcome=RunOutcome.CORE_DECIDED, turns=1, finish_attempts=1,
                  core_decision=FakeCore.missing_evidence({("c", "e")}).propose_finish(
                      __import__("zonghe_runtime.abi", fromlist=["ProposeFinishRequest"]).ProposeFinishRequest(),
                      authority_epoch=0,
                  )),
    )[0]
    assert with_real.core_accepted is False

    # Now neutralise the consumer.
    monkeypatch.setattr(
        RunResult, "core_accepted", property(lambda self: True), raising=True
    )
    neutralised = (
        RunResult(outcome=RunOutcome.CORE_DECIDED, turns=1, finish_attempts=1,
                  core_decision=FakeCore.missing_evidence({("c", "e")}).propose_finish(
                      __import__("zonghe_runtime.abi", fromlist=["ProposeFinishRequest"]).ProposeFinishRequest(),
                      authority_epoch=0,
                  )),
    )[0]
    # With the consumer removed, the refusal is invisible — different verdicts now look alike.
    assert neutralised.core_accepted is True


# ======================================================================================
# The structural guarantee: the Runtime cannot call state.finish()
# ======================================================================================


def test_there_is_no_completion_method_anywhere_in_the_production_surface() -> None:
    """The owner's §11: "The Runtime never executes state.finish() and has no equivalent."

    Swept over the production package's public surface, so adding one is caught immediately.
    """
    import zonghe_runtime
    import zonghe_runtime.runtime as rt

    banned = ("finish_state", "state_finish", "mark_done", "set_done", "complete_run", "set_completed")
    modules = [zonghe_runtime, rt]
    for mod in modules:
        names = {n.lower() for n in dir(mod)}
        for b in banned:
            assert b not in names, f"{mod.__name__}.{b} would give the Runtime a completion path"


def test_core_client_protocol_has_no_authority_acquiring_method() -> None:
    """The client protocol cannot be used to **acquire** authority — there is no method for it.

    **R2.2 update, and the distinction it preserves.** R1's version asserted the method set was
    exactly the four R1 hypercalls. R2.2 adds `authorize_action`, so that literal is stale — but the
    control's *intent* is not, and it is the intent that matters: the point was never "four
    methods", it was **"no method grants anything"**.

    `authorize_action` passes that test and it is worth saying why rather than waving it through.
    It *asks a question and receives an answer*. It cannot set permission, cannot cache it, and
    returns a value Core produced with the epoch and binding Core chose. Every power the Runtime
    has over it is a **weak** one: to decline to ask, or to refuse to use the answer. A method that
    could *grant* — `set_permission`, `mark_allowed`, `grant_lease`, `admit_evidence` — would fail
    this control, and the forbidden-token scan below is what catches a future one.
    """
    from zonghe_runtime.runtime import CoreClient

    methods = {n for n in dir(CoreClient) if not n.startswith("_")}

    # The known surface, asserted exactly so an *addition* is a deliberate, reviewed act rather
    # than a drift. `authorize_action` is here because R2.2 implemented the §10 slice.
    # R5 adds `task_authority` and `lease`, and both pass the test above for the same reason
    # `authorize_action` does: each is a question. `task_authority` reads what the task *means* and
    # cannot write it (its projection's `origin` is a fixed literal, so a caller cannot even claim
    # Core-origin); `lease` asks to be the single Runtime writer and receives an answer whose type
    # carries no permission, criterion, evidence or verdict (§38). Neither can grant anything, and
    # the forbidden-token scan below is what catches a future method that could.
    #
    # **R9 C2-R0 removed `record_event` from this set.** It was the only member of the ABI/0.2 seam
    # that could write Core's durable history from a Guest frame, and it is gone from ABI/0.3. The set
    # is asserted exactly, so its return is a red control rather than a drift.
    assert methods == {
        "open_run",
        "authorize_action",
        "view",
        "settle_effect",
        "propose_finish",
        "task_authority",
        "lease",
    }
    assert "record_event" not in methods, "the ABI/0.2 sixth returned to the signed seam"

    # And the property that survives any future addition: nothing here can acquire or set.
    #
    # Matching precision matters here, and the first draft got it wrong: a plain `finish` token
    # matched `propose_finish` via `endswith("_finish")`, flagging the *proposal* method as an
    # acquiring one — the exact inverse of what it does. A control that fails on the design's
    # central method is noise, and noise gets suppressed, which is how a real finding later slips
    # through. So the tokens are matched as **whole verbs** on the leading segment: the verb the
    # method's name *starts* with is what it does.
    acquiring_verbs = {
        "grant", "set", "mark", "admit", "allow", "approve", "enable", "advance", "bump",
        "permit", "assign", "issue", "mint", "authorize_final",
    }
    legal_leading_verbs = {"open", "authorize", "record", "view", "propose", "query", "get", "read", "ask"}

    offenders: set[str] = set()
    for m in methods:
        lead = m.split("_", 1)[0]
        if lead in acquiring_verbs and lead not in legal_leading_verbs:
            offenders.add(m)

    assert not offenders, (
        f"CoreClient exposes {sorted(offenders)!r}, which would let the Runtime acquire authority. "
        "Asking is permitted; setting is not."
    )

    # The specific method the R2.2 debate centred on: `authorize_action` ASKS. Asserted by showing
    # the protocol has no *setter* counterpart, so authorization cannot be pushed into Core from
    # here even though it can be requested.
    assert "authorize_action" in methods
    assert not {m for m in methods if m.startswith("set_") or m.startswith("grant_")}


def test_classify_proposal_can_only_yield_step_kinds() -> None:
    """The model cannot introduce a step kind; both sides are closed enums."""
    for pk in ProposalKind:
        assert isinstance(classify_proposal(Proposal(kind=pk)), StepKind)

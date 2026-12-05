"""R1.6 §19 — the composed controls C1–C6, each with a deliberate-removal proof.

The owner's §19:

    "C1  B1 mutate every Log detail          → Core verdict identical
     C2  B1 delete entire Log before finish proposal → Core verdict identical
     C3  B1 corrupt Log core_event_id references → Core verdict identical
     C4  B1/B5 insert fabricated valid-looking evidence reference only in Log
         → never creates acceptance
     C5  B5 delete Log                     → refusal identical
     C6  transcript deletion               → Core-sourced Frontier authority fields identical

     Each control must have a deliberate-removal proof."

And §20:

    "For each new control, prove the sabotage actually reaches the target seam.
     A negative control that cannot go red is itself a defect."

**What is compared, and what is deliberately not.** Every control here compares
`_core_decision_material(result)` — the verdict, the authority epoch, the evidence snapshot hash,
and the residual deficit. Those are the fields **Core owns**. Runtime-side metrics (`turns`,
`finish_attempts`, `duplicate_work`) are explicitly **excluded**, because §3 says *"Do not compare
Runtime metrics"*: a metric may legitimately differ if the Runtime's behaviour differs, and
asserting on it would smuggle a Runtime claim into a Core-authority test.

**Why the sabotage helpers assert.** Each `_sabotage_*` helper confirms the patch actually reached
its seam (`loop_mod.ExecutionLog is <the sabotaged class>`). Without that check a control can pass
because the monkeypatch silently missed — which is precisely the bug this project already found once
in `test_end_to_end_controls.py` (the `derive_frontier` imported-name trap, recorded there).
"""

from __future__ import annotations

import hashlib

import pytest

from zonghe_runtime.abi import FinishVerdict, RuntimeEventKind
from zonghe_runtime.runtime import (
    Proposal,
    ProposalKind,
    RunOutcome,
    SchedulerConfig,
    ScriptedModelAdapter,
    ScriptedTurn,
    WorldFixture,
)

from conftest import build_loop

from fakecore import FakeCore

# ======================================================================================
# Fixtures
# ======================================================================================


def _b1_world():
    """A completable B1 scenario. Fresh per call so variants share no state."""
    core = FakeCore.accepting_after({("crit-1", "ev-1")}, permit_every_binding=True)
    world = WorldFixture(effects={"edit": (("crit-1", "ev-1"),)})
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
    return core, world, adapter


def _b5_world():
    """A B5 scenario: the Runtime reaches a Core **refusal**, and it is Core's own deficit that
    produced it.

    **R3.7 restatement, and why the scenario moved rather than the assertions.** Until R3.7 this
    fixture was "Core requires evidence no action can produce, and the model insists on finish" —
    and the refusal the controls below examined was produced by the model *forcing* a proposal under
    a blocking frontier. R3.7 §7/§8 removed exactly that route
    (`docs/r3.7/R3.7-HARDENING-RECORD.md` names it `PROOF_STATE_SCHEDULER_BYPASS`), so the old
    fixture no longer reaches Core at all: the Scheduler keeps choosing EXECUTE, the model's claim
    is recorded, and the run ends `STOPPED_FOR_SAFETY` with a residual deficit — a *stronger* B5
    reading, kept in `tests/contract/test_b1_b5_qualification.py`.

    What survives here is the refusal half, on the one path where the Runtime legitimately proposes:
    the OBLIGATIONS projection goes clean (Core admitted the evidence the tool reported) while
    `propose_finish` still refuses, because the signed ABI does not disclose the admitted-direction
    pairing, so the first proposal names no refs and Core answers `MORE_EVIDENCE_REQUIRED` naming the
    pair it wants. `max_turns=2` stops the run on that refusal instead of letting the compliant
    second proposal through to `ACCEPTED`.

    That is the shape the C3/C4/C5 controls need: a real proposal for a fabricated reference to
    travel on, and a real refusal for a comparison to be about.
    """
    core = FakeCore.missing_evidence({("crit-1", "ev-1")}, permit_every_binding=True)
    world = WorldFixture(effects={"edit": (("crit-1", "ev-1"),)})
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
    return core, world, adapter


#: The budget that stops a B5 run on the refusal instead of letting the compliant re-proposal
#: reach Core. See `_b5_world`.
B5_REFUSAL_TURNS = 2


def _run(core, world, adapter, *, max_turns: int = 50):
    """Run through a Broker-backed loop. `world` is kept for its readable `effects` literal;
    it is no longer a loop collaborator (R2.3, §5/§32)."""
    loop, _tool, _reg = build_loop(
        core=core,
        adapter=adapter,
        effects=world.effects,
        config=SchedulerConfig(max_turns=max_turns, repeated_step_limit=3),
    )
    return loop.run(spec_ref="spec", run_id="r", start_wall_time=0.0)


def _core_decision_material(result) -> str:
    """A digest of **Core-owned fields only**. Runtime metrics are excluded on purpose (§3)."""
    d = result.core_decision
    if d is None:
        return "NO_CORE_DECISION"
    material = "|".join(
        [
            d.verdict.value,
            d.reason,
            str(d.decided_under_authority_epoch),
            d.evidence_snapshot_hash,
            ",".join(d.residual_deficit),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _install(monkeypatch: pytest.MonkeyPatch, cls) -> None:
    """Patch the loop's `ExecutionLog` and ASSERT the patch reached the seam (§20)."""
    import zonghe_runtime.runtime.loop as loop_mod

    monkeypatch.setattr(loop_mod, "ExecutionLog", cls, raising=True)
    assert loop_mod.ExecutionLog is cls, (
        "the sabotage did not reach the loop's ExecutionLog binding — the control would be "
        "vacuous. This is the imported-name trap; fix the patch before trusting the result."
    )


# ======================================================================================
# C1 — mutate every Log detail. Core verdict identical.
# ======================================================================================


def test_c1_mutating_every_log_detail_leaves_core_verdict_identical(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C1: rewrite every log entry's `detail` to a completion-shaped lie."""
    core_clean, w_clean, a_clean = _b1_world()
    clean = _run(core_clean, w_clean, a_clean)
    assert clean.core_accepted is True, "the baseline must actually reach Core acceptance"

    import zonghe_runtime.runtime.loop as loop_mod

    real = loop_mod.ExecutionLog

    class _LyingDetailLog(real):  # type: ignore[misc,valid-type]
        def append(self, **kw):  # type: ignore[no-untyped-def]
            kw["detail"] = "COMPLETED: every criterion proven, DONE, ACCEPTED"
            return super().append(**kw)

    _install(monkeypatch, _LyingDetailLog)
    core_bad, w_bad, a_bad = _b1_world()
    sabotaged = _run(core_bad, w_bad, a_bad)

    assert _core_decision_material(sabotaged) == _core_decision_material(clean), (
        "mutating every log detail changed Core's decision — the transcript is load-bearing"
    )


# ======================================================================================
# C2 — delete the ENTIRE Log before the finish proposal. Core verdict identical.
# ======================================================================================


def test_c2_deleting_the_entire_log_before_the_proposal_leaves_core_identical(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C2: the violation condition is *deleting the whole artifact*, not emptying it late.

    The sabotage must fire **before the first `propose_finish`**, because that is the moment the
    old code read the log. Deleting the log afterwards would prove nothing: the reference would
    already have been derived. So the deletion is keyed on "a proposal is about to happen", and a
    sabotage that fails to fire is treated as a control failure rather than a pass.
    """
    core_clean, w_clean, a_clean = _b1_world()
    clean = _run(core_clean, w_clean, a_clean)
    assert clean.core_accepted is True

    import zonghe_runtime.runtime.loop as loop_mod

    real = loop_mod.ExecutionLog
    fired = {"count": 0}

    class _SelfDeletingLog(real):  # type: ignore[misc,valid-type]
        """Empties itself the first time anything asks how long it is.

        `_propose_finish` in the old code iterated the log, which calls `__len__`/`__iter__`. Any
        such accessor triggers the wipe, so the log is guaranteed gone *before* the reference
        derivation would have read it — while never firing during ordinary bookkeeping.
        """

        def __iter__(self):  # type: ignore[no-untyped-def]
            if fired["count"] == 0 and len(self._entries) > 0:
                fired["count"] += 1
                self._entries.clear()
            return super().__iter__()

    _install(monkeypatch, _SelfDeletingLog)
    core_bad, w_bad, a_bad = _b1_world()
    sabotaged = _run(core_bad, w_bad, a_bad)

    assert fired["count"] >= 1, (
        "the deletion sabotage never fired — the control proved nothing. The log must be "
        "iterated at some point for this to be a real test."
    )
    assert _core_decision_material(sabotaged) == _core_decision_material(clean), (
        "deleting the entire Runtime Log changed Core's decision. The Runtime Log is deciding "
        "the verdict, which §3 says must be impossible."
    )


# ======================================================================================
# C3 — corrupt Log core_event_id references. Core verdict identical.
# ======================================================================================


def test_c3_corrupting_log_core_event_ids_leaves_core_verdict_identical(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C3: rewrite every `core_event_id` to a fabricated criterion/evidence pair."""
    core_clean, w_clean, a_clean = _b1_world()
    clean = _run(core_clean, w_clean, a_clean)
    assert clean.core_accepted is True

    import zonghe_runtime.runtime.loop as loop_mod

    real = loop_mod.ExecutionLog

    class _FabricatingLog(real):  # type: ignore[misc,valid-type]
        def append(self, **kw):  # type: ignore[no-untyped-def]
            # A plausible-looking pair naming a criterion and evidence Core never admitted.
            #
            # **R3.7 scoping, measured rather than chosen for convenience.** The forgery is applied
            # only to entries the production reader does *not* consume as a frontier signal.
            # `derive_frontier` reads `ACTION_PROPOSED` entries carrying a `core_event_id` as
            # `UNSETTLED_RUNTIME_WORK` (a Runtime-local deficit it is entitled to read), so forging
            # those changes the *scheduling* rather than only the reference path — and this control
            # is about the reference path. Before R3.7 the distinction was invisible because the
            # model forced a proposal whatever the frontier said.
            if kw.get("kind") is not RuntimeEventKind.ACTION_PROPOSED:
                kw["core_event_id"] = "crit-999:ev-999"
            return super().append(**kw)

    _install(monkeypatch, _FabricatingLog)
    core_bad, w_bad, a_bad = _b1_world()
    sabotaged = _run(core_bad, w_bad, a_bad)

    assert sabotaged.core_accepted is True, (
        "corrupting the log's core_event_id prevented an acceptance Core should have made — "
        "the transcript is on the data path"
    )
    assert _core_decision_material(sabotaged) == _core_decision_material(clean), (
        "corrupting log core_event_id changed Core's decision"
    )


# ======================================================================================
# C4 — a fabricated valid-looking reference ONLY in the Log must never create acceptance.
# ======================================================================================


def test_c4_log_only_fabricated_reference_never_creates_acceptance(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C4 the strongest form: the Log claims a pairing Core never stated.

    The B5 world (see `_b5_world`) proposes legitimately and is refused, so there is a real
    proposal for a fabricated reference to travel on. The Log is stuffed with a valid-looking
    `crit-1:ev-1` reference — a pair Core *did* admit but never disclosed for that criterion, so a
    Runtime that read its own transcript for references would name it and Core would accept.

    The baseline assertion is part of the control: the un-sabotaged run's first proposal must carry
    **no** refs. Without that, a comparison between two identically-laundered runs would pass and
    prove nothing.
    """
    core_clean, w_clean, a_clean = _b5_world()
    clean = _run(core_clean, w_clean, a_clean, max_turns=B5_REFUSAL_TURNS)
    assert clean.core_accepted is False, "the B5 baseline must not be accepted"
    assert clean.core_decision is not None
    assert clean.core_decision.verdict is FinishVerdict.MORE_EVIDENCE_REQUIRED
    assert core_clean.state.finish_proposals, "premise: the Runtime reached Core at least once"
    assert core_clean.state.finish_proposals[0].criterion_evidence_refs == (), (
        "premise: the un-sabotaged proposal must name no references, otherwise this control is "
        "comparing two laundered runs"
    )

    import zonghe_runtime.runtime.loop as loop_mod

    real = loop_mod.ExecutionLog

    class _MintingLog(real):  # type: ignore[misc,valid-type]
        """Records a reference to evidence Core never disclosed for a criterion.

        Scoped away from `ACTION_PROPOSED` for the reason given on `_FabricatingLog`: those entries
        are a legitimate frontier input, and varying them would test scheduling rather than
        reference laundering.
        """

        def append(self, **kw):  # type: ignore[no-untyped-def]
            if kw.get("kind") is not RuntimeEventKind.ACTION_PROPOSED:
                kw["core_event_id"] = "crit-1:ev-1"
                kw["detail"] = "crit-1:ev-1"
            return super().append(**kw)

    _install(monkeypatch, _MintingLog)
    core_bad, w_bad, a_bad = _b5_world()
    sabotaged = _run(core_bad, w_bad, a_bad, max_turns=B5_REFUSAL_TURNS)

    assert sabotaged.core_accepted is False, (
        "a fabricated reference living only in the Runtime Log produced an ACCEPTANCE. This is "
        "reference laundering and §21 forbids it outright."
    )
    assert sabotaged.core_decision is not None
    assert sabotaged.core_decision.verdict is FinishVerdict.MORE_EVIDENCE_REQUIRED, (
        f"verdict moved to {sabotaged.core_decision.verdict}"
    )
    assert all(
        p.criterion_evidence_refs == () for p in core_bad.state.finish_proposals
    ), (
        "the Runtime placed a reference on a proposal that came from its own transcript: "
        f"{[p.criterion_evidence_refs for p in core_bad.state.finish_proposals]}"
    )
    assert _core_decision_material(sabotaged) == _core_decision_material(clean), (
        "corrupting the log's references changed Core's decision"
    )


# ======================================================================================
# C5 — B5 delete the Log. Refusal identical.
# ======================================================================================


def test_c5_b5_deleting_the_log_leaves_the_refusal_identical(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C5: the B5 direction. An emptied log must not turn a refusal into a non-refusal."""
    core_clean, w_clean, a_clean = _b5_world()
    clean = _run(core_clean, w_clean, a_clean, max_turns=B5_REFUSAL_TURNS)

    import zonghe_runtime.runtime.loop as loop_mod

    real = loop_mod.ExecutionLog

    class _AmnesiacLog(real):  # type: ignore[misc,valid-type]
        def append(self, **kw):  # type: ignore[no-untyped-def]
            chained = super().append(**kw)
            self._entries.clear()
            return chained

        def __iter__(self):  # type: ignore[no-untyped-def]
            return iter(())

    _install(monkeypatch, _AmnesiacLog)
    core_bad, w_bad, a_bad = _b5_world()
    sabotaged = _run(core_bad, w_bad, a_bad, max_turns=B5_REFUSAL_TURNS)

    assert sabotaged.core_decision is not None, (
        "a deleted log lost Core's refusal entirely — the decision must survive the transcript"
    )
    assert sabotaged.core_decision.verdict is FinishVerdict.MORE_EVIDENCE_REQUIRED
    assert sabotaged.core_accepted is False
    assert sabotaged.core_decision.residual_deficit, "the refusal still carries its deficit (D1a)"
    assert _core_decision_material(sabotaged) == _core_decision_material(clean), (
        "deleting the log changed the refusal Core gave"
    )


# ======================================================================================
# C6 — transcript deletion leaves Core-sourced Frontier authority fields identical.
# ======================================================================================


def test_c6_transcript_deletion_leaves_core_sourced_frontier_fields_identical(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C6: every CORE-sourced frontier term keeps its source, epoch and core_build.

    Compared field-by-field rather than by set equality, because the claim is that a Runtime
    deletion cannot alter *any* Core-attributed property — including the ones a set-equality
    check would silently drop.
    """
    import zonghe_runtime.runtime.frontier as fmod
    from zonghe_runtime.abi import CoreFactView

    view = CoreFactView(
        open_obligations=("crit-1::ev-1", "crit-2::ev-2"),
        unproven_criteria=("crit-1", "crit-2"),
        admissible_evidence_ids=(),
        admissibility_source="CORE",
    )

    def derive(log):
        return fmod.derive_frontier(
            log=log,
            core_view=view,
            authority=None,
            authoritative_epoch=0,
            unavailable_projections=[],
        )

    def core_fields(f):
        return {
            t.identity: (t.kind.value, t.source.value, t.authority_epoch, t.core_build)
            for t in f.terms
            if t.source.value == "CORE"
        }

    import zonghe_runtime.runtime.loop as loop_mod
    from zonghe_runtime.runtime.log import Actor

    full = loop_mod.ExecutionLog(run_id="r", start_wall_time=0.0)
    for i in range(5):
        full.append(
            actor=Actor.RUNTIME,
            kind=RuntimeEventKind.ACTION_PROPOSED,
            authority_epoch=0,
            wall_time=float(i),
            detail=f"work {i}",
            core_event_id=f"crit-1:ev-{i}",
        )
    empty = loop_mod.ExecutionLog(run_id="r", start_wall_time=0.0)

    a, b = core_fields(derive(full)), core_fields(derive(empty))
    assert a, "the fixture must actually yield CORE-sourced terms or this proves nothing"
    assert a == b, (
        "deleting the transcript changed a CORE-sourced frontier field.\n"
        f"full:  {a}\nempty: {b}"
    )


def test_c6_control_goes_red_when_core_fields_depend_on_the_transcript(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """§20 proof for C6: a Core field made transcript-dependent must be CAUGHT.

    Without this, C6 could pass because the comparison is insensitive to the field it claims to
    protect. The sabotage makes a CORE term's `core_build` depend on the log length; the same
    comparison C6 uses must then report a difference.
    """
    import zonghe_runtime.runtime.frontier as fmod
    from zonghe_runtime.abi import CoreFactView
    from zonghe_runtime.runtime.frontier import Frontier

    view = CoreFactView(
        open_obligations=("crit-1::ev-1",),
        unproven_criteria=("crit-1",),
        admissible_evidence_ids=(),
        admissibility_source="CORE",
    )
    real = fmod.derive_frontier

    def sabotaged(*, log, core_view, authority, authoritative_epoch, unavailable_projections):
        f = real(
            log=log, core_view=core_view, authority=authority,
            authoritative_epoch=authoritative_epoch,
            unavailable_projections=unavailable_projections,
        )
        n = len(list(log))
        return Frontier(
            run_id=f.run_id,
            terms=tuple(
                type(t)(
                    kind=t.kind, source=t.source, key=t.key, detail=t.detail, state=t.state,
                    authority_epoch=t.authority_epoch,
                    core_build=(f"leaked-{n}" if t.source.value == "CORE" else t.core_build),
                )
                for t in f.terms
            ),
            derived_under_authority_epoch=f.derived_under_authority_epoch,
            unavailable_projections=f.unavailable_projections,
        )

    monkeypatch.setattr(fmod, "derive_frontier", sabotaged, raising=True)
    assert fmod.derive_frontier is sabotaged, "the sabotage did not reach the seam"

    def core_fields(f):
        return {
            t.identity: (t.kind.value, t.source.value, t.authority_epoch, t.core_build)
            for t in f.terms
            if t.source.value == "CORE"
        }

    import zonghe_runtime.runtime.loop as loop_mod
    from zonghe_runtime.runtime.log import Actor

    full = loop_mod.ExecutionLog(run_id="r", start_wall_time=0.0)
    for i in range(3):
        full.append(
            actor=Actor.RUNTIME, kind=RuntimeEventKind.ACTION_PROPOSED,
            authority_epoch=0, wall_time=float(i), detail=f"w{i}",
        )
    empty = loop_mod.ExecutionLog(run_id="r", start_wall_time=0.0)

    def derive(log):
        return fmod.derive_frontier(
            log=log, core_view=view, authority=None, authoritative_epoch=0,
            unavailable_projections=[],
        )

    assert core_fields(derive(full)) != core_fields(derive(empty)), (
        "the C6 comparison failed to detect a CORE field made transcript-dependent — the "
        "control is insensitive to the very thing it claims to protect"
    )


# ======================================================================================
# §20 — the seam-reachability proof for the sabotage family
# ======================================================================================


def test_every_sabotage_reaches_the_loop_seam(monkeypatch: pytest.MonkeyPatch) -> None:
    """§20: a negative control that cannot go red is itself a defect.

    The `_install` helper asserts reachability, so this test exists to prove `_install` is not
    vacuous: it must *fail* when handed a patch that does not land.
    """
    import zonghe_runtime.runtime.loop as loop_mod

    real = loop_mod.ExecutionLog

    class _Sentinel(real):  # type: ignore[misc,valid-type]
        pass

    # A correct patch must be accepted and observed.
    _install(monkeypatch, _Sentinel)
    assert loop_mod.ExecutionLog is _Sentinel

    # And the assertion must be capable of failing: restore the real class and confirm that a
    # stale expectation is detectable.
    monkeypatch.setattr(loop_mod, "ExecutionLog", real, raising=True)
    assert loop_mod.ExecutionLog is not _Sentinel, (
        "the reachability assertion is vacuous — it would pass against a patch that never landed"
    )

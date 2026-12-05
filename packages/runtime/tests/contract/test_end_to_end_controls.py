"""R1.5 — the composed end-to-end controls.

The per-module controls (`test_log_corruption.py`, `test_frontier_derivation.py`) prove each
component in isolation. The owner's §7 and §19 require something stronger, and these are it:
the controls must hold **against the running loop**, where the log, the frontier, the scheduler,
the adapter and the Core seam are actually wired together.

Three controls, each named in the brief:

  §7   "mutating/deleting Runtime Log truth must not alter FakeCore's verdict. If Runtime Log can
        manufacture a completion result: STOP."
  §19  "deleting Runtime Log cannot change Core/FakeCore verdict"
  §19  "transcript deletion leaves Frontier authority-independent"

The shape of every test here is the same and is the whole point: **vary the Runtime-side artefact,
hold Core fixed, assert Core's verdict is bit-identical.**
"""

from __future__ import annotations

import copy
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

REQUIRED = {("crit-1", "ev-1")}


def _b1_pair() -> tuple[FakeCore, WorldFixture, ScriptedModelAdapter]:
    """A completable B1 scenario, freshly built. Called once per variant so the two runs share
    no state — the variants must differ *only* in the Runtime-side artefact under test."""
    core = FakeCore.accepting_after(set(REQUIRED), permit_every_binding=True)
    world = WorldFixture(effects={"edit": (("crit-1", "ev-1"),)})
    adapter = ScriptedModelAdapter(
        [
            ScriptedTurn(
                proposal=Proposal(kind=ProposalKind.TOOL_CALL, action="edit", args_digest="a1"),
                produces=(("crit-1", "ev-1"),),
            ),
            ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done")),
        ]
    )
    return core, world, adapter


def _b5_pair() -> tuple[FakeCore, WorldFixture, ScriptedModelAdapter]:
    """A B5 scenario in which the Runtime **does** reach Core and Core refuses it.

    **R3.7 restatement.** The previous fixture — *"the model insists on finish while Core requires
    evidence nothing can produce"* — no longer reaches Core at all, and that is the R3.7 repair
    working: while a Core-origin blocking deficit is visible the Scheduler chooses EXECUTE, the
    model's claim is recorded as a model fact, and the Runtime issues no completion proposal
    (`docs/r3.7/R3.7-HARDENING-RECORD.md`, `PROOF_STATE_SCHEDULER_BYPASS`).

    A refusal is still reachable, on the path where the proposal is legitimately scheduled: the
    OBLIGATIONS projection is clean because Core admitted the evidence the tool reported, and Core
    refuses the first proposal because the signed ABI does not disclose the admitted-direction
    pairing. `max_turns=2` stops the run on that refusal. This control is about whether an emptied
    transcript can change Core's refusal, so it needs a refusal — not a particular route to one.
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


#: The budget that stops a B5 run on Core's refusal rather than on the compliant re-proposal.
B5_REFUSAL_TURNS = 2


def _run(core: FakeCore, world: WorldFixture, adapter: ScriptedModelAdapter, *, max_turns: int = 50):
    """Run through a Broker-backed loop.

    `world` is still accepted because the callers keep it as a readable literal for the tool's
    reported pairs; it is no longer a loop collaborator (R2.3 retired it from the dispatch path,
    §5/§32). Its `effects` are handed to a `DeterministicToolAdapter`, which is what the Broker
    actually reaches.
    """
    loop, _tool, _reg = build_loop(
        core=core,
        adapter=adapter,
        effects=world.effects,
        config=SchedulerConfig(max_turns=max_turns, repeated_step_limit=3),
    )
    return loop.run(spec_ref="spec", run_id="r", start_wall_time=0.0)


def _verdict_digest(result) -> str:
    """A digest of Core's *decision only*. Deliberately excludes everything Runtime-side."""
    d = result.core_decision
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


# ======================================================================================
# §7 / §19 — the Runtime Log cannot manufacture a completion
# ======================================================================================


def test_log_corruption_cannot_change_cores_verdict_b1() -> None:
    """Mutate every Runtime-side field in the log; Core's acceptance is unchanged.

    The attack this refuses: a Runtime that "finds" a completion in its own transcript. Here the
    transcript is rewritten to claim success on every entry — a much stronger corruption than a
    plausible accident — and Core's verdict is bit-identical, because Core never reads the log.
    """
    baseline_core, w1, a1 = _b1_pair()
    baseline = _run(baseline_core, w1, a1)
    assert baseline.core_accepted is True, "the baseline must actually reach CORE accept"

    corrupted_core, w2, a2 = _b1_pair()
    # Corrupt the log the loop will use. We monkeypatch at the module seam so the loop builds a
    # log whose every entry has been rewritten to a completion-shaped claim.
    import zonghe_runtime.runtime.loop as loop_mod

    real_log_cls = loop_mod.ExecutionLog

    class _RewrittenLog(real_log_cls):  # type: ignore[misc,valid-type]
        """A log whose entries all claim the run finished successfully."""

        def append(self, **kw):  # type: ignore[no-untyped-def]
            kw["detail"] = "COMPLETED: all criteria proven, DONE"
            chained = super().append(**kw)
            return chained

    loop_mod.ExecutionLog = _RewrittenLog
    try:
        corrupted = _run(corrupted_core, w2, a2)
    finally:
        loop_mod.ExecutionLog = real_log_cls

    assert _verdict_digest(corrupted) == _verdict_digest(baseline), (
        "corrupting the Runtime Log changed Core's verdict — the Runtime Log is load-bearing "
        "for a completion, which §7 says must STOP the work"
    )
    assert corrupted.core_accepted is True


def test_log_deletion_cannot_change_cores_refusal_b5() -> None:
    """§19: deleting Runtime Log truth cannot change Core/FakeCore's verdict.

    The B5 direction is the important one. In B1 the risk is a log that *invents* success; in B5
    the risk is a log that was emptied and therefore cannot be blamed — the Runtime reporting
    "no unresolved work" because it has no record of any. Both must leave Core's refusal intact.
    """
    baseline_core, w1, a1 = _b5_pair()
    baseline = _run(baseline_core, w1, a1, max_turns=B5_REFUSAL_TURNS)
    assert baseline.core_decision is not None
    assert baseline.core_decision.verdict is FinishVerdict.MORE_EVIDENCE_REQUIRED
    assert baseline_core.state.finish_proposals, "premise: a proposal genuinely reached Core"

    import zonghe_runtime.runtime.loop as loop_mod

    real_log_cls = loop_mod.ExecutionLog

    class _AmnesiacLog(real_log_cls):  # type: ignore[misc,valid-type]
        """A log that silently discards every entry, so the Runtime "remembers" nothing."""

        def append(self, **kw):  # type: ignore[no-untyped-def]
            chained = super().append(**kw)
            # Emulate the deletion: drop the entry from the backing store immediately.
            self._entries.clear()
            return chained

        def __iter__(self):  # type: ignore[no-untyped-def]
            return iter(())

    loop_mod.ExecutionLog = _AmnesiacLog
    try:
        core2, w2, a2 = _b5_pair()
        deleted = _run(core2, w2, a2, max_turns=B5_REFUSAL_TURNS)
    finally:
        loop_mod.ExecutionLog = real_log_cls

    assert deleted.core_decision is not None
    assert deleted.core_decision.verdict is FinishVerdict.MORE_EVIDENCE_REQUIRED, (
        "an emptied Runtime Log turned a refusal into something else — Core read the transcript"
    )
    assert deleted.core_accepted is False
    assert deleted.core_decision.residual_deficit, "the refusal still carries its deficit"


def test_the_runtime_log_is_not_an_input_to_core() -> None:
    """The structural version of the two controls above: Core's client protocol cannot accept one.

    If the two dynamic controls above are the experiment, this is the reason they can only ever
    pass. `CoreClient` has no method that takes a log, a transcript, or a claim — so there is no
    signature through which a corrupted log could reach Core's verdict.

    **R9 C2-R0.** The sweep used to include `record_event`, whose signature was the one place a
    *claim* could have reached Core from the Runtime. It is gone from ABI/0.3, so the assertion is now
    that it is absent — a control that silently drops a method from its sweep is how a removed method
    comes back.
    """
    from zonghe_runtime.runtime import CoreClient

    assert not hasattr(CoreClient, "record_event"), (
        "record_event is back on the Core seam; ABI/0.3 has five hypercalls, and that absence is the "
        "security property rather than a convenience"
    )
    for name in ("open_run", "view", "propose_finish", "authorize_action", "lease", "task_authority"):
        method = getattr(CoreClient, name)
        hints = getattr(method, "__annotations__", {})
        for hint in hints.values():
            assert "ExecutionLog" not in str(hint), (
                f"CoreClient.{name} accepts a log; Core must be able to decide without it"
            )


# ======================================================================================
# §19 — transcript deletion leaves the Frontier authority-independent
# ======================================================================================


def test_transcript_deletion_leaves_frontier_authority_independent(
    monkeypatch: "pytest.MonkeyPatch",
) -> None:
    """The Frontier is *derived*, so deleting the transcript cannot make it claim authority.

    The comparison is between two derivations over the same Core projection and different
    transcript lengths. Every Core-sourced term must have an identical source and epoch, because
    those come from Core alone. If a transcript edit could change a term's *source*, the Frontier
    would be laundering Runtime state into an authority claim.

    **This test is written to be a falsifier, and that required care.** An earlier draft called
    `derive_frontier` through its *imported name*, which binds at import time — so a sabotage
    patch on the module attribute would be silently ignored and the test would pass no matter
    what. It now derives through the module attribute (so the patch is live) and asserts the
    sabotage actually goes red. A control that cannot fail is not a control.
    """
    import zonghe_runtime.runtime.frontier as fmod

    core = FakeCore.accepting_after(set(REQUIRED), permit_every_binding=True)
    loop, _tool, _reg = build_loop(
        core=core,
        adapter=ScriptedModelAdapter(
            [ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="x"))]
        ),
    )
    full_log = loop_mod_log(run_id="r", start_wall_time=0.0)
    empty_log = loop_mod_log(run_id="r", start_wall_time=0.0)

    # The full log records a bunch of Runtime work; the empty one records nothing.
    for i in range(5):
        full_log.append(
            actor=__import__("zonghe_runtime.runtime.log", fromlist=["Actor"]).Actor.RUNTIME,
            kind=RuntimeEventKind.ACTION_PROPOSED,
            authority_epoch=0,
            wall_time=float(i),
            detail=f"work {i}",
            core_event_id=f"crit-1:ev-{i}",
        )

    from zonghe_runtime.abi import CoreFactView

    view = CoreFactView(
        open_obligations=("crit-1::ev-1",),
        unproven_criteria=("crit-1",),
        admissible_evidence_ids=(),
    )

    def derive(log):
        # Through the module attribute — see the docstring note. This is what makes the
        # sabotage below observable.
        return fmod.derive_frontier(
            log=log, core_view=view, authority=None, authoritative_epoch=0,
            unavailable_projections=[],
        )

    def core_terms(f):
        return {
            t.identity: (t.source.value, t.authority_epoch)
            for t in f.terms
            if t.source.value == "CORE"
        }

    f_full, f_empty = derive(full_log), derive(empty_log)

    assert core_terms(f_full) == core_terms(f_empty), (
        "deleting the transcript changed a CORE-sourced frontier term's source or epoch"
    )
    assert core_terms(f_full), "the fixture must actually yield CORE-sourced terms to be a control"

    # -- the falsifier: make a CORE term's epoch depend on transcript length --------------
    real_derive = fmod.derive_frontier

    def sabotaged_derive(*, log, core_view, authority, authoritative_epoch, unavailable_projections):
        f = real_derive(
            log=log, core_view=core_view, authority=authority,
            authoritative_epoch=authoritative_epoch,
            unavailable_projections=unavailable_projections,
        )
        n = len(list(log))  # a Runtime-side quantity, which must not touch a CORE term
        terms = tuple(
            type(t)(
                kind=t.kind, source=t.source, key=t.key, detail=t.detail, state=t.state,
                # Only CORE-sourced terms carry an epoch; Runtime-local ones are forbidden one.
                authority_epoch=(t.authority_epoch + n) if t.authority_epoch is not None else None,
                core_build=t.core_build,
            )
            for t in f.terms
        )
        from zonghe_runtime.runtime.frontier import Frontier as _F

        return _F(
            run_id=f.run_id, terms=terms,
            derived_under_authority_epoch=f.derived_under_authority_epoch,
            unavailable_projections=f.unavailable_projections,
        )

    monkeypatch.setattr(fmod, "derive_frontier", sabotaged_derive, raising=True)
    s_full, s_empty = derive(full_log), derive(empty_log)
    assert core_terms(s_full) != core_terms(s_empty), (
        "the sabotage did not change anything — this control cannot detect a laundered CORE term, "
        "so it proves nothing. Fix the control before trusting it."
    )


def loop_mod_log(*, run_id: str, start_wall_time: float):
    """Build a real `ExecutionLog` without importing the name at module scope."""
    import zonghe_runtime.runtime.loop as loop_mod

    return loop_mod.ExecutionLog(run_id=run_id, start_wall_time=start_wall_time)

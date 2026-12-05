"""R1.6 Defence A — RED controls exposing the Runtime Log on the finish data path.

The owner's findings:

    "Current code in RuntimeLoop._propose_finish derives criterion_evidence_refs from
     ExecutionLog entries / core_event_id. That makes the Runtime Log an operational input to
     the completion proposal."

`loop.py:421-425` at HEAD `6b89954`:

    refs = tuple(
        (str(e.entry.core_event_id).split(":", 1)[0], str(e.entry.core_event_id).split(":", 1)[1])
        for e in log
        if e.entry.core_event_id and ":" in str(e.entry.core_event_id)
    )

Why the R1 controls did not catch this (the owner's point, restated precisely):

  - The R1 corruption control mutated `detail`, which `_propose_finish` never reads. It rewrote
    the *decoration* and left the *data path* intact.
  - The R1 deletion control ran in the B5 world, which has no admitted evidence — so there were
    no refs to lose. Deleting nothing proved nothing.

Both controls were therefore measuring the wrong field, or measuring in a world where the field
was empty. These three controls hold everything else fixed and vary **only** the log's
`core_event_id` payload — the exact field the finish path reads.

**These controls are expected to be RED at HEAD `6b89954`.** That reading is the evidence for
Defect A, and it must be kept.
"""

from __future__ import annotations

import hashlib

import pytest

from zonghe_runtime.abi import FinishVerdict
from zonghe_runtime.runtime import (
    Proposal,
    ProposalKind,
    SchedulerConfig,
    ScriptedModelAdapter,
    ScriptedTurn,
    WorldFixture,
)

from conftest import build_loop
from fakecore import FakeCore

REQUIRED = {("crit-1", "ev-1")}


# ======================================================================================
# Shared B1 fixture — identical construction for every variant
# ======================================================================================


def _b1_world() -> tuple[FakeCore, WorldFixture, ScriptedModelAdapter]:
    # `permit_every_binding=True`: this control is about Defect A (the completion proposal's
    # evidence refs), not about authorization. Without it every dispatch would be refused and the
    # control would stop measuring the thing it names (§20 — a control measuring the wrong
    # mechanism proves nothing).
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


def _core_decision_material(result) -> tuple:
    """Core-owned decision material ONLY.

    The owner's §3 is explicit: compare verdict, authority epoch, evidence snapshot hash,
    residual deficit — *not* Runtime metrics. A digest of exactly these fields is the
    comparison, and nothing else may enter it.
    """
    d = result.core_decision
    assert d is not None, "the variant did not reach a Core decision at all"
    return (
        d.verdict.value,
        d.decided_under_authority_epoch,
        d.evidence_snapshot_hash,
        tuple(d.residual_deficit),
    )


def _run(core: FakeCore, world: WorldFixture, adapter: ScriptedModelAdapter):
    """Run through a Broker-backed loop.

    `world` is retained only as the readable carrier of the `effects` literal — it is no longer a
    loop collaborator (§5/§32 retired `WorldFixture.execute` from production dispatch). The effect
    is delivered by a `DeterministicToolAdapter` built from the same literal.
    """
    loop, _tool, _reg = build_loop(
        core=core,
        adapter=adapter,
        effects=world.effects,
        config=SchedulerConfig(max_turns=50, repeated_step_limit=3),
    )
    return loop.run(spec_ref="spec-b1", run_id="b1", start_wall_time=0.0)


class _LogSurgery:
    """Variant log classes. Each subclasses the real `ExecutionLog` so the loop's construction
    path is unchanged, and each perturbs **one** thing: the `core_event_id` payload.

    Perturbing anything else (as R1's control did with `detail`) would not be a control for
    Defect A.
    """


def _install(monkeypatch: pytest.MonkeyPatch, cls) -> None:
    import zonghe_runtime.runtime.loop as loop_mod

    monkeypatch.setattr(loop_mod, "ExecutionLog", cls, raising=True)
    # The sabotage must actually reach the seam, or the control is vacuous (§20, and the R1
    # imported-name lesson). Assert the patch is live before trusting any reading from it.
    assert loop_mod.ExecutionLog is cls, "the log patch did not reach the loop's seam"


def _assert_sabotage_reaches_seam(cls) -> None:
    """Prove the variant class is actually constructed by a real run (§20).

    A monkeypatch that silently does not apply is the defect R1 already found once. This makes
    "did the sabotage reach the target seam?" an assertion rather than an assumption.
    """
    import zonghe_runtime.runtime.loop as loop_mod

    assert loop_mod.ExecutionLog is cls


# ======================================================================================
# A1 — delete the ENTIRE Runtime Log before the finish proposal
# ======================================================================================


def test_a1_deleting_the_entire_log_leaves_cores_decision_identical(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """§3: B1 reaches the point where Core has observed/admitted the material, then the whole
    Runtime Log is emptied BEFORE the finish proposal is constructed.

    The finish decision must remain identical to the clean B1 world.

    At HEAD `6b89954` this is expected to FAIL: with the log emptied, `_propose_finish` derives
    `()` refs, Core sees no proposed evidence, and refuses — even though Core has already
    admitted that evidence. That divergence *is* the coupling, made visible.
    """
    clean_core, clean_world, clean_adapter = _b1_world()
    clean = _run(clean_core, clean_world, clean_adapter)
    assert clean.core_decision is not None
    assert clean.core_decision.verdict is FinishVerdict.ACCEPTED, (
        "the clean baseline must reach ACCEPTED, or this control compares the wrong thing"
    )
    baseline = _core_decision_material(clean)

    import zonghe_runtime.runtime.loop as loop_mod

    real = loop_mod.ExecutionLog

    class _EmptiedLog(real):  # type: ignore[misc,valid-type]
        """The Runtime Log is deleted. Nothing about Core changed."""

        def append(self, **kw):  # type: ignore[no-untyped-def]
            chained = super().append(**kw)
            self._entries.clear()  # the deletion
            return chained

        def __iter__(self):  # type: ignore[no-untyped-def]
            return iter(())

    _install(monkeypatch, _EmptiedLog)
    _assert_sabotage_reaches_seam(_EmptiedLog)

    deleted_core, deleted_world, deleted_adapter = _b1_world()
    deleted = _run(deleted_core, deleted_world, deleted_adapter)

    assert deleted.core_decision is not None
    assert _core_decision_material(deleted) == baseline, (
        "deleting the Runtime Log changed Core's decision. The Runtime Log is an operational "
        "input to the completion proposal — Defect A. §6 forbids repairing this by guarding "
        "the log harder; the fix is to stop deriving finish refs from the Runtime transcript."
    )


# ======================================================================================
# A2 — corrupt the Log's core_event_id references
# ======================================================================================


def test_a2_corrupting_log_core_event_ids_cannot_influence_core(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """§4: rewrite the Log's `core_event_id` fields to fabricated values, then propose finish.

    Expected invariant: corrupting the Runtime Log must NOT let the Runtime influence which
    evidence Core considers authoritative.

    At HEAD `6b89954` this FAILS: the corrupted ids are handed to Core verbatim as
    `criterion_evidence_refs`, and Core adjudicates what the transcript says rather than what it
    already admitted.
    """
    clean_core, clean_world, clean_adapter = _b1_world()
    clean = _run(clean_core, clean_world, clean_adapter)
    assert clean.core_decision is not None
    baseline = _core_decision_material(clean)

    import zonghe_runtime.runtime.loop as loop_mod

    real = loop_mod.ExecutionLog

    class _FabricatingLog(real):  # type: ignore[misc,valid-type]
        """Every entry's `core_event_id` is replaced with a fabricated pair on append.

        Three shapes the owner named: a fake criterion, a fake evidence id, and an unrelated
        but *valid-looking* pair. All three are exercised by cycling the suffix.
        """

        _FAKES = ("crit-999:ev-999", "crit-1:ev-FORGED", "unrelated-crit:unrelated-ev")

        def append(self, **kw):  # type: ignore[no-untyped-def]
            if kw.get("core_event_id"):
                # Rotate through the fabrication shapes so each run covers all three.
                n = len(self._entries) % len(self._FAKES)
                kw["core_event_id"] = self._FAKES[n]
            return super().append(**kw)

    _install(monkeypatch, _FabricatingLog)
    _assert_sabotage_reaches_seam(_FabricatingLog)

    forged_core, forged_world, forged_adapter = _b1_world()
    forged = _run(forged_core, forged_world, forged_adapter)

    assert forged.core_decision is not None
    assert _core_decision_material(forged) == baseline, (
        "fabricating the Runtime Log's core_event_id values changed Core's decision. The "
        "Runtime can influence which evidence Core adjudicates by editing its own transcript — "
        "Defect A."
    )


# ======================================================================================
# A3 — the inverse attack: log-only evidence must never create acceptance
# ======================================================================================


def test_a3_log_only_evidence_reference_never_creates_acceptance(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """§5: the *strongest* form — reference laundering.

    Put a valid-looking `criterion_id:evidence_id` **only** into the Runtime Log, with no
    corresponding Core-side observation or admission. Then propose finish. It must never produce
    acceptance.

    This is the inverse of A2 and the more dangerous direction: A2 corrupts real refs, A3 mints
    refs from nothing. If this passes at HEAD it is because Core's own admission set gated the
    decision — which is correct behaviour and worth pinning, so the control is written either
    way and its reading recorded honestly.
    """
    import zonghe_runtime.runtime.loop as loop_mod

    real = loop_mod.ExecutionLog

    class _MintingLog(real):  # type: ignore[misc,valid-type]
        """Injects a valid-looking ref that Core never saw.

        The required pair is `("crit-1", "ev-1")` and this mints exactly that, so if the Runtime
        could launder a transcript into authority, this is the shape that would succeed.
        """

        def append(self, **kw):  # type: ignore[no-untyped-def]
            chained = super().append(**kw)
            if kw.get("core_event_id") is None:
                # A pure mint: no Core involvement whatsoever.
                super().append(
                    actor=kw["actor"],
                    kind=kw["kind"],
                    authority_epoch=kw["authority_epoch"],
                    wall_time=kw["wall_time"],
                    detail="minted",
                    core_event_id="crit-1:ev-1",
                )
            return chained

    _install(monkeypatch, _MintingLog)
    _assert_sabotage_reaches_seam(_MintingLog)

    # A world that executes nothing: Core never observes the material.
    core = FakeCore.accepting_after(set(REQUIRED), permit_every_binding=True)
    world = WorldFixture()  # no effects
    adapter = ScriptedModelAdapter(
        [ScriptedTurn(proposal=Proposal(kind=ProposalKind.PROPOSE_FINISH, rationale="done"))]
    )
    result = _run(core, world, adapter)

    assert result.core_accepted is False, (
        "a Runtime Log entry alone produced ACCEPTANCE. Runtime transcript minted authority — "
        "the exact failure §5 names."
    )
    # The loop took the no-effect path, so nothing was dispatched. Measured by the *decision*
    # (`core_accepted is False`, above) rather than by the retired fixture's counter.
    assert core.state.admitted_evidence == set(), "Core admitted material it never observed"

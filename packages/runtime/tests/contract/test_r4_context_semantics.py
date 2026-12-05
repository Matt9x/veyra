"""R4 §10–§15, §27–§29 — what the compiled projection says, and what it refuses to say.

The controls here are about *meaning*, not about bytes: which zone a fact may live in, whose fact it
is, what makes the protected prefix move, and what the frame does when Core says it does not know.
Byte identity is the next file's subject.
"""

from __future__ import annotations

from fakecore import FakeCore

from zonghe_runtime.abi import CoreFactView
from zonghe_runtime.runtime import (
    CompiledContext,
    ContextBudget,
    ContextEpoch,
    CriterionFact,
    EpochCause,
    Frontier,
    ItemKind,
    KIND_ALLOWED_ZONES,
    KIND_TRUST,
    NEVER_DROP_KINDS,
    Proposal,
    ProposalKind,
    PROTECTED_ZONES,
    SALIENCE_BY_KIND,
    SchedulerConfig,
    ScriptedModelAdapter,
    ScriptedTurn,
    StepKind,
    TaskAuthoritySnapshot,
    TERM_TO_ITEM_KIND,
    Trust,
    TurnFact,
    ZoneId,
    compile_context,
    derive_frontier,
)
from zonghe_runtime.runtime.frontier import FrontierTermKind
from zonghe_runtime.runtime.log import ExecutionLog

from conftest import build_loop


TASK = TaskAuthoritySnapshot(
    spec_ref="spec-sem",
    spec_version=2,
    authority_revision="rev-1",
    criteria=(CriterionFact("C-1", "the edit applies", "read_file"),),
    must_not_modify=("docs/architecture/06-CONTEXT-COMPILER.md",),
)


def _frontier(view: CoreFactView | None, *, epoch: int = 0) -> Frontier:
    return derive_frontier(
        log=ExecutionLog(run_id="r4-sem", start_wall_time=0.0),
        core_view=view,
        authority=None,
        authoritative_epoch=epoch,
    )


def _compile(frontier: Frontier, *, scheduled=StepKind.EXECUTE, budget=None, epoch=None, task=TASK,
             turn_facts=(), material=()):
    return compile_context(
        task=task,
        frontier=frontier,
        scheduled_step=scheduled,
        motivated_by=("OPEN_OBLIGATION", "C-1::ev-1"),
        epoch=epoch or ContextEpoch(),
        material=material,
        turn_facts=turn_facts,
        budget=budget,
    )


# ======================================================================================
# §16 — the boundary table itself
# ======================================================================================


def test_the_kind_table_is_total_and_the_boundary_is_the_table():
    """Every kind declares a trust and a zone, and no kind may straddle protected and disposable.

    A kind allowed in both Z1 and Z3 would be a kind that could be *promoted* — the table is the whole
    boundary, so its two structural properties are asserted directly rather than trusted.
    """
    from zonghe_runtime.runtime import ItemKind as K

    assert set(KIND_ALLOWED_ZONES) == set(K)
    assert set(KIND_TRUST) == set(K)
    assert set(SALIENCE_BY_KIND) == set(K), "every kind needs a deterministic salience base"

    for kind, zones in KIND_ALLOWED_ZONES.items():
        if zones & PROTECTED_ZONES:
            assert zones <= PROTECTED_ZONES, (
                f"{kind.value} may live in both a protected and a disposable zone "
                f"({sorted(z.value for z in zones)}): promotion would be representable"
            )
        else:
            assert not (zones & PROTECTED_ZONES)

    assert KIND_TRUST[K.OBSERVATION] is Trust.OBSERVED_UNTRUSTED
    assert KIND_TRUST[K.CRITERION] is Trust.TASK_AUTHORITY
    assert KIND_TRUST[K.SCHEDULED_STEP] is Trust.RUNTIME_CONTROL
    assert KIND_TRUST[K.CORE_TERM_OBLIGATION] is Trust.CORE_PROOF


def test_every_frontier_term_kind_is_projected_into_z2():
    """A total mapping, so a new frontier kind cannot quietly vanish from the model's view."""
    assert set(TERM_TO_ITEM_KIND) == set(FrontierTermKind)


def test_z0_and_z1_kinds_are_never_droppable():
    """`06-…` §2: "Z0 and Z1 may not shrink" — mechanically, not by intention."""
    for kind, zones in KIND_ALLOWED_ZONES.items():
        if zones <= PROTECTED_ZONES:
            assert kind in NEVER_DROP_KINDS, f"{kind.value} lives in a protected zone but is droppable"


# ======================================================================================
# §11/§12 — Z2 says what is owed, why this step, and whose fact each line is
# ======================================================================================


def test_z2_names_the_blocking_proof_state_the_step_and_the_motivator():
    """§11's own examples, for each of the three blocking carriers R3.7 made executable."""
    cases = {
        StepKind.REPAIR: CoreFactView(failed_gates=("Tests Gate",)),
        StepKind.OBSERVE: CoreFactView(unavailable_gates=("Typecheck Gate",)),
        StepKind.EXECUTE: CoreFactView(open_obligations=("C-1::ev-1",)),
    }
    for step, view in cases.items():
        frame = _compile(_frontier(view), scheduled=step)
        z2 = frame.zone(ZoneId.Z2).text
        assert f"scheduled_step = {step.value}" in z2, (step, z2)
        assert "motivated_by = OPEN_OBLIGATION:C-1::ev-1" in z2
        assert "expected this turn:" in z2
        assert f"expected:{step.value}" in z2
        assert "counts:" in z2, "the countable claim (§2.1 rule 3) must always be present"


def test_the_step_is_rendered_as_runtime_control_and_never_as_authority():
    """§12 — structurally: the Scheduler's decision carries `RUNTIME_CONTROL`, proof state `CORE_PROOF`.

    The distinction must not depend on the reader parsing a sentence, so the *trust* of each item is
    asserted, and the step's own text states what it is not.
    """
    frame = _compile(_frontier(CoreFactView(failed_gates=("Tests Gate",))), scheduled=StepKind.REPAIR)
    items = frame.zone(ZoneId.Z2)
    body = items.text

    assert f'"trust":"{Trust.RUNTIME_CONTROL.value}"' in body
    assert f'"trust":"{Trust.CORE_PROOF.value}"' in body
    assert "NOT a Core verdict and NOT task authority" in body
    # And no item anywhere claims a verdict: there is no field for one.
    assert "PASSED" not in body.replace("all gates PASS", "")


def test_a_clean_frontier_still_renders_the_scheduled_finish_step():
    """The PROPOSE_FINISH row: the frame says the step and that Core decides — not that it is done.

    The check is **structural**: an item is rendered with exactly five keys, none of which can carry a
    verdict. Searching the text for verdict words would fail on the very sentence that denies one
    ("NOT a Core verdict"), which is noise — so the property asserted is the one that matters: there is
    no field for a verdict to arrive in.
    """
    import json

    frame = _compile(_frontier(CoreFactView()), scheduled=StepKind.PROPOSE_FINISH)
    z2 = frame.zone(ZoneId.Z2).text

    assert "scheduled_step = PROPOSE_FINISH" in z2
    assert "state whether you believe the work is done; Core decides" in z2
    for item in json.loads(z2)["items"]:
        assert set(item) == {"kind", "trust", "key", "text", "unsafe_to_truncate"}, (
            f"a rendered item carries {sorted(item)}; a field beyond these five is where a verdict "
            f"would arrive, and the projection must have nowhere to put one"
        )
    assert "NOT a Core verdict and NOT task authority" in z2, (
        "the scheduled step must say what it is not, since it is the one item that could be mistaken "
        "for authority"
    )


# ======================================================================================
# §7.1 control 4 / §4 of the signed design — UNKNOWN is rendered as unknown
# ======================================================================================


def test_an_unknown_outcome_is_rendered_as_unknown_and_survives_pressure():
    """`06-…` §4: *"If nothing is known, the compiler writes 'outcome unknown'"* — and §2.1 rule 4
    makes it ineligible for omission under pressure.

    The log entry the Broker writes for a lost acknowledgement is the fixture; the control asserts the
    phrase rather than an inference, because "the model is told we do not know" is the property.
    """
    log = ExecutionLog(run_id="r4-unknown", start_wall_time=0.0)
    from zonghe_runtime.abi import RuntimeEventKind

    log.append(
        actor=__import__("zonghe_runtime.runtime.log", fromlist=["Actor"]).Actor.TOOL,
        kind=RuntimeEventKind.ACTION_PROPOSED,
        authority_epoch=0,
        wall_time=0.0,
        detail="SETTLED run:att-1 state=OBSERVED_UNKNOWN verdict=SUCCEEDED receipt=yes",
    )
    frame = compile_context(
        task=TASK,
        frontier=_frontier(CoreFactView(open_obligations=("C-1::ev-1",))),
        scheduled_step=StepKind.OBSERVE,
        motivated_by=("UNSETTLED_RUNTIME_WORK", "unsettled:run:inv-1"),
        epoch=ContextEpoch(),
        log=log,
        budget=ContextBudget(chars=1),  # maximum pressure: it must survive anyway
    )
    z2 = frame.zone(ZoneId.Z2).text
    assert "outcome unknown" in z2
    assert "do not treat as success or failure" in z2
    assert frame.zone(ZoneId.Z2).outcome.value == "REFUSED", (
        "with the budget below the protected prefix the disposable zones drop and Z2 must refuse "
        "rather than lose an UNKNOWN"
    )


# ======================================================================================
# §27 — the epoch moves for declared causes
# ======================================================================================


def _cause(**overrides) -> EpochCause:
    base = dict(
        protocol_version="ZR-PROTOCOL-1",
        spec_ref=TASK.spec_ref,
        spec_version=TASK.spec_version,
        authority_revision=TASK.authority_revision,
        criteria_digest=EpochCause.digest_of(TASK.criteria),
    )
    base.update(overrides)
    return EpochCause(**base)


def test_the_epoch_moves_only_for_the_four_declared_causes():
    """§27: task/spec revision, authority revision, accepted criterion change, protocol version.

    Each cause is exercised in isolation, and the control asserts **both** halves of the invariant: the
    value and the reason move, *and* the prefix bytes move. A reason with unchanged bytes would be
    unattributable — the reader would be told the protocol changed and shown a prefix that had not —
    which is why the protocol revision is rendered in Z0 rather than described only in a comment.
    """
    from dataclasses import replace as _replace

    frontier = _frontier(CoreFactView(open_obligations=("C-1::ev-1",)))
    base_epoch = ContextEpoch(value=1, causes=_cause(), prefix_hash="x")

    def compile_with(task, protocol_version="ZR-PROTOCOL-1"):
        return compile_context(
            task=task,
            frontier=frontier,
            scheduled_step=StepKind.EXECUTE,
            motivated_by=("OPEN_OBLIGATION", "C-1::ev-1"),
            epoch=base_epoch,
            protocol_version=protocol_version,
        )

    baseline = compile_with(TASK)
    assert baseline.epoch.value == 1 and baseline.epoch.reasons == (), baseline.epoch

    cases = {
        "authority revision changed": (_replace(TASK, authority_revision="rev-2"), "ZR-PROTOCOL-1"),
        "task spec revision changed": (_replace(TASK, spec_version=3), "ZR-PROTOCOL-1"),
        "protocol version changed": (TASK, "ZR-PROTOCOL-2"),
        "accepted criterion set changed": (
            _replace(TASK, criteria=(CriterionFact("C-1", "the edit applies", "run_tests"),)),
            "ZR-PROTOCOL-1",
        ),
    }
    for expected_reason, (task, protocol_version) in cases.items():
        frame = compile_with(task, protocol_version)
        assert frame.epoch.value == 2, (expected_reason, frame.epoch)
        assert expected_reason in frame.epoch.reasons, (expected_reason, frame.epoch.reasons)
        assert frame.prefix_hash != baseline.prefix_hash, (
            f"{expected_reason!r} moved the epoch but not the prefix bytes — the reason names a cause "
            f"the frame does not show"
        )


def test_non_causes_do_not_move_the_epoch_or_the_prefix():
    """§27's negative half: a Frontier change, new material, another turn, or pressure is not a cause.

    This is the distinction §28 makes measurable: Z2/Z3/Z4 change every turn, and neither the epoch nor
    the protected bytes may follow them.
    """
    epoch = ContextEpoch(value=1, causes=_cause(), prefix_hash="x")
    quiet = _compile(_frontier(CoreFactView()), epoch=epoch)
    busy = _compile(
        _frontier(CoreFactView(failed_gates=("Tests Gate",), open_obligations=("C-1::ev-1",))),
        epoch=epoch,
        turn_facts=(TurnFact(key="turn", text="turn 5"),),
        budget=ContextBudget(chars=1),
    )

    assert quiet.epoch.value == busy.epoch.value == 1, "the epoch moved for a non-cause"
    assert quiet.epoch.reasons == busy.epoch.reasons == ()
    assert quiet.prefix_hash == busy.prefix_hash, "a non-cause moved the protected prefix"
    assert quiet.zone(ZoneId.Z2).hash != busy.zone(ZoneId.Z2).hash, (
        "premise: the proof state really did change between the two frames"
    )


def test_z1_is_unchanged_while_z2_changes():
    """§28 — "Core proof state changes every turn… that should change Z2 without rewriting Z1"."""
    epoch = ContextEpoch(value=1, causes=_cause(), prefix_hash="x")
    before = _compile(_frontier(CoreFactView(failed_gates=("Tests Gate",))), epoch=epoch)
    after = _compile(_frontier(CoreFactView()), epoch=epoch)

    assert before.zone(ZoneId.Z1).hash == after.zone(ZoneId.Z1).hash
    assert before.zone(ZoneId.Z2).hash != after.zone(ZoneId.Z2).hash


# ======================================================================================
# §29 — the same task and artefacts compile different guidance for different steps
# ======================================================================================


def test_the_scheduler_step_conditions_the_frame_without_touching_the_protected_prefix():
    """§29's control: REPAIR / OBSERVE / EXECUTE must compile different Z2 and identical Z0/Z1."""
    frontier = _frontier(CoreFactView(failed_gates=("Tests Gate",)))
    frames = {
        step: _compile(frontier, scheduled=step)
        for step in (StepKind.REPAIR, StepKind.OBSERVE, StepKind.EXECUTE)
    }
    assert len({f.zone(ZoneId.Z2).hash for f in frames.values()}) == 3, (
        "the compile of two different scheduled steps produced identical Z2 — the Scheduler's "
        "intent is not reaching the model"
    )
    assert len({f.zone(ZoneId.Z0).hash for f in frames.values()}) == 1
    assert len({f.zone(ZoneId.Z1).hash for f in frames.values()}) == 1
    assert len({f.prefix_hash for f in frames.values()}) == 1, (
        "a different scheduled step moved the protected prefix — §27 forbids that"
    )


# ======================================================================================
# §13 — the de-escalation is recorded, and never rewrites the Scheduler's decision
# ======================================================================================


def test_a_model_request_for_input_does_not_rewrite_the_scheduled_step():
    """§13: the frame states the scheduled step, and the log keeps both facts apart.

    RED-free by construction (the ruling in `docs/r4/R4-REQUEST-INPUT-RULING.md` changed no behaviour);
    what this control adds is that the *record* is right: `SCHEDULER_CHOICE` still names the step the
    Scheduler chose, the terminal entry names the de-escalation, and neither is folded into the other.
    """
    core = FakeCore.accepting_after({("C-1", "ev-1")}, permit_every_binding=True)
    captured: list[CompiledContext] = []

    class _Asking:
        def name(self) -> str:
            return "asking"

        def propose(self, turn_input):  # type: ignore[no-untyped-def]
            captured.append(turn_input.context)
            return Proposal(kind=ProposalKind.REQUEST_INPUT, rationale="need a human")

    loop, _tool, _reg = build_loop(
        core=core,
        adapter=_Asking(),
        effects={"edit": (("C-1", "ev-1"),)},
        config=SchedulerConfig(max_turns=4),
        task_authority=TASK,
    )
    result = loop.run(spec_ref="spec-sem", run_id="r4-deescalate", start_wall_time=0.0)

    from zonghe_runtime.abi import RuntimeEventKind

    choices = [
        e.entry.detail
        for e in loop.last_log.entries
        if e.entry.kind is RuntimeEventKind.SCHEDULER_CHOICE
    ]
    stopped = [
        e.entry.detail
        for e in loop.last_log.entries
        if e.entry.kind is RuntimeEventKind.RUNTIME_STOPPED
    ]
    assert result.outcome.value == "ASKED_HUMAN"
    assert choices and choices[0].startswith("step=EXECUTE"), choices
    assert any("ASK_HUMAN via model" in d for d in stopped), stopped
    assert "scheduled_step = EXECUTE" in captured[0].zone(ZoneId.Z2).text, (
        "the frame the model received must state the step the Scheduler chose"
    )

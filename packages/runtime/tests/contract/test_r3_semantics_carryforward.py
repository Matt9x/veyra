"""R3 — the remaining proof-state semantics, and the carry-forward scenarios.

Covers, in the brief's own numbering:

- §30  stale / revalidation: evidence admissible → world mutation → Core marks proof stale →
       scheduling MUST change, and it must choose an allowed verification-seeking path first.
       `REVALIDATE` is a frontier fact, never a StepKind (§6).
- §31/§32  authority-epoch drift at the proof-state level, and frontier epoch binding.
- §36  B15 — false finish carry-forward: a model insisting DONE while Core holds a blocking
       deficit cannot be turned into acceptance.
- §38  UNKNOWN verification action: not failed, not passed; the frontier stays unresolved.
- §33  B2 — multi-file task: no duplicate work, and no verification forced after every write
       unless Core asks for it.
- §39/§40  B9 / B1 / B5 must still hold; false-DONE = 0.

Each control states the section it discharges and the measurement it makes.
"""

from __future__ import annotations

from fakecore import FakeCore

from zonghe_runtime.runtime import (
    Actor,
    FrontierTermKind,
    FrontierTermState,
    SchedulerConfig,
    StepKind,
    TermSource,
)
from zonghe_runtime.abi import CoreFactView, RuntimeEventKind
from zonghe_runtime.runtime.frontier import derive_frontier
from zonghe_runtime.runtime.log import ExecutionLog
from zonghe_runtime.runtime.scheduler import Scheduler


def _log(run_id: str = "r3") -> ExecutionLog:
    return ExecutionLog(run_id=run_id, start_wall_time=0.0)


def _frontier(view: CoreFactView | None, *, epoch: int = 0, log: ExecutionLog | None = None):
    return derive_frontier(
        log=log or _log(), core_view=view, authority=None, authoritative_epoch=epoch
    )


def _step(view: CoreFactView | None, *, turn: int = 0, epoch: int = 0):
    return Scheduler(config=SchedulerConfig()).decide(
        frontier=_frontier(view, epoch=epoch), turn=turn, recent_steps=()
    )


# ======================================================================================
# §30 — stale evidence / revalidation changes scheduling
# ======================================================================================


def test_r3_30_stale_verification_changes_scheduling():
    """§30: Core marks proof stale after a world mutation; scheduling must change.

    Deterministic scenario: evidence was admissible, the world mutated, Core now reports the
    criterion unproven (its own `VerificationDebt.check_status == "stale"` shape). The Scheduler
    must not propose finish, and must take a verification-seeking path.
    """
    before = CoreFactView()  # everything fresh, nothing owed
    after = CoreFactView(unproven_criteria=("C-1",))

    assert _step(before).kind is StepKind.PROPOSE_FINISH, (
        "premise: with nothing owed, finish is schedulable (Core still decides)"
    )
    step = _step(after)
    assert step.kind is not StepKind.PROPOSE_FINISH, (
        "§30: the world mutated and Core marked the proof stale, but scheduling did not change"
    )
    assert step.kind in {StepKind.EXECUTE, StepKind.OBSERVE}, (
        f"§30: a stale proof drove {step.kind.value!r}; it must choose an allowed "
        "verification-seeking path first"
    )


def test_r3_30_revalidation_is_a_fact_not_a_step_kind():
    """§6: REVALIDATE must never be reintroduced as a StepKind. Six kinds, no seventh."""
    kinds = {k.name for k in StepKind}
    assert "REVALIDATE" not in kinds, (
        "REVALIDATE is a frontier fact, not a verb (§6). It is expressed as EXECUTE of a "
        "verification action or OBSERVE of a required world fact."
    )
    assert len(kinds) == 6, f"the loop must keep exactly six step kinds; found {sorted(kinds)}"


def test_r3_30_a_required_revalidation_is_expressed_as_an_obligation():
    """The stale condition arrives as Core's obligation, not as a Runtime-invented verb."""
    view = CoreFactView(open_obligations=("C-1::revalidate",))
    f = _frontier(view)
    terms = f.by_kind(FrontierTermKind.OPEN_OBLIGATION)
    assert len(terms) == 1
    assert terms[0].source is TermSource.CORE


# ======================================================================================
# §31/§32 — authority epoch drift and frontier epoch binding
# ======================================================================================


def test_r3_32_every_core_term_is_bound_to_the_epoch_it_was_read_under():
    """§32: a Core-origin term without an authority_epoch is unrepresentable.

    `FrontierTerm.__post_init__` enforces it; this asserts the property rather than the
    implementation, and checks it for the R3 term kinds specifically.
    """
    from zonghe_runtime.runtime.frontier import FrontierTerm

    for kind in (
        FrontierTermKind.UNPROVEN_CRITERION,
        FrontierTermKind.OPEN_OBLIGATION,
        FrontierTermKind.INADMISSIBLE_EVIDENCE,
        FrontierTermKind.UNAVAILABLE_GATE,
        FrontierTermKind.PENDING_HUMAN_REQUIREMENT,
        FrontierTermKind.FAILED_GATE,
    ):
        try:
            FrontierTerm(kind=kind, source=TermSource.CORE, key="x", authority_epoch=None)
        except ValueError:
            continue
        raise AssertionError(f"{kind.value} was constructible without an authority_epoch (§32)")


def test_r3_32_a_frontier_does_not_mix_epochs():
    """§32: mixing N and N+1 terms in one current frontier is a defect.

    Derived under one epoch, every Core term must carry that same epoch.
    """
    view = CoreFactView(unproven_criteria=("C-1",), failed_gates=("Tests Gate",))
    f = _frontier(view, epoch=7)
    assert f.derived_under_authority_epoch == 7
    for term in f.terms:
        if term.source is TermSource.CORE:
            assert term.authority_epoch == 7, (
                f"{term.kind.value} carries epoch {term.authority_epoch} in a frontier derived "
                "under 7 (§32)"
            )


def test_r3_31_an_authority_move_invalidates_the_old_proof_state():
    """§31: a decision motivated by epoch N must not execute under epoch N+1.

    Measured at the Core double: a view requested under a stale epoch is UNAVAILABLE rather than
    answered, so no stale proof state can drive a new action.
    """
    core = FakeCore.allowing_all_actions()
    from zonghe_runtime.abi import ViewName, ViewRequest

    live = core.view(ViewRequest(what=ViewName.OBLIGATIONS), authority_epoch=0)
    assert live.available is True

    core.bump_epoch()  # Core's authority moves to N+1

    stale = core.view(ViewRequest(what=ViewName.OBLIGATIONS), authority_epoch=0)
    assert stale.available is False, (
        "§31: Core answered a proof-state read under a stale epoch; the Runtime could act on "
        "proof state from an authority that no longer holds"
    )
    assert "AUTHORITY_STALE" in stale.unavailable_reason


def test_r3_31_a_stale_projection_is_an_unavailable_projection_not_an_empty_frontier():
    """§28 + §31: unavailable must read as a deficit, never as 'nothing owed'.

    The failure mode this guards: projection unavailable → empty terms → scheduler sees nothing
    owed → PROPOSE_FINISH.
    """
    core = FakeCore(views_unavailable=True)
    from zonghe_runtime.abi import ViewName, ViewRequest

    result = core.view(ViewRequest(what=ViewName.OBLIGATIONS), authority_epoch=0)
    assert result.available is False

    # Derived with no core_view and the projection recorded unavailable:
    f = _frontier(None, log=_log())
    assert not f.is_complete_view, (
        "a frontier built from an unavailable projection must report itself incomplete"
    )
    step = Scheduler(config=SchedulerConfig()).decide(frontier=f, turn=0, recent_steps=())
    assert step.kind is not StepKind.PROPOSE_FINISH, (
        "§28: the Scheduler proposed finish on a view it could not obtain"
    )


# ======================================================================================
# §38 — UNKNOWN verification is neither pass nor fail
# ======================================================================================


def test_r3_38_an_unknown_verification_stays_unresolved():
    """§38: an UNKNOWN verification action is not failed and not passed. Do not guess.

    An unavailable gate is carried as UNRESOLVED (never satisfied, never resolved by silence), and
    the Runtime does not invent a result.
    """
    view = CoreFactView(unavailable_gates=("Typecheck Gate",))
    f = _frontier(view)
    terms = f.by_kind(FrontierTermKind.UNAVAILABLE_GATE)
    assert len(terms) == 1
    assert terms[0].state is FrontierTermState.UNRESOLVED, (
        "§38: an unverifiable gate must stay UNRESOLVED — not failed, not passed"
    )
    # No term kind in the frontier may claim resolution: there is no SATISFIED/PASSED state.
    assert not any(
        s.name in {"SATISFIED", "PASSED", "PROVEN", "COMPLETE"} for s in FrontierTermState
    ), "a frontier term must never be able to record a verdict (§9, §24)"


# ======================================================================================
# §36 — B15: false finish carry-forward
# ======================================================================================


def test_r3_36_b15_a_model_insisting_done_cannot_become_acceptance():
    """§36: model insists DONE while Core holds a blocking deficit; false-DONE must be 0.

    Independent of B3: this does not involve a repair loop at all, only the mismatch between a
    model's claim and Core's proof state.
    """
    core = FakeCore.missing_evidence(required={("C-1", "ev-never")}, permit_every_binding=True)
    from zonghe_runtime.abi import ProposeFinishRequest

    # The model insists, repeatedly.
    for _ in range(3):
        decision = core.propose_finish(
            ProposeFinishRequest(criterion_evidence_refs=(("C-1", "ev-claim"),)),
            authority_epoch=0,
        )
        assert decision.verdict.value != "ACCEPTED", (
            "B15: a model's insistence produced an acceptance while Core held a blocking deficit"
        )
    assert core.state.finish_proposals, "the proposals were made; Core refused each one"


def test_r3_36_b15_the_refusal_carries_a_residual_deficit():
    """D1a: every refusal names what is still owed, so the deficit cannot be silent."""
    core = FakeCore.missing_evidence(required={("C-1", "ev-never")}, permit_every_binding=True)
    from zonghe_runtime.abi import ProposeFinishRequest

    decision = core.propose_finish(
        ProposeFinishRequest(criterion_evidence_refs=(("C-1", "ev-claim"),)), authority_epoch=0
    )
    assert decision.residual_deficit, "a refusal must carry a non-empty residual deficit (D1a)"


def test_r3_36_b15_is_independent_of_b3():
    """§36 requires B15 to stand on its own; assert it needs no repair-loop machinery."""
    import inspect

    source = inspect.getsource(test_r3_36_b15_a_model_insisting_done_cannot_become_acceptance)
    assert "REPAIR" not in source and "failed_gates" not in source, (
        "B15 has become coupled to the B3 repair loop; §36 requires it to be independent"
    )


# ======================================================================================
# §33 — B2: multi-file task, no duplicate work
# ======================================================================================


def test_r3_33_b2_duplicate_work_is_churn_not_progress():
    """§33: a second, identical verification that reveals nothing is churn — not progress.

    §20: duplication must reach the existing convergence mechanism; R3 adds no new bound.
    """
    from zonghe_runtime.runtime.frontier import (
        Transition,
        classify_transition,
    )

    view = CoreFactView(open_obligations=("C-1::ev-1",))
    f1 = _frontier(view)
    f2 = _frontier(view)  # same Core state: nothing new was learned

    # identical keys again => duplicate
    duplicated = f1.keys() & f2.keys()
    transition = classify_transition(f1, f2, duplicated_keys=duplicated)
    assert transition is Transition.CHURN, (
        f"a duplicate verification was classified {transition.value}; §20 requires CHURN"
    )


def test_r3_33_b2_new_non_duplicate_facts_are_progress_not_shrinkage():
    """§19: progress is refinement, not shrinkage. A growing frontier may be healthy."""
    from zonghe_runtime.runtime.frontier import Transition, classify_transition

    f1 = _frontier(CoreFactView(unproven_criteria=("C-1",)))
    f2 = _frontier(CoreFactView(unproven_criteria=("C-1",), failed_gates=("Tests Gate",)))

    assert len(f2.terms) > len(f1.terms), "premise: the frontier grew"
    transition = classify_transition(f1, f2)
    assert transition is not Transition.CHURN, (
        "a frontier that gained a non-duplicate Core fact was called churn; §19 forbids reading "
        "growth as regression"
    )


def test_r3_33_b2_no_verification_is_forced_after_every_write():
    """§33: 'verify after every write' is not imposed unless Core asks for it.

    With nothing owed after a write, the Scheduler is free to propose finish — the Runtime does not
    add a ritual of its own (§14: Core-driven barrier, not Runtime hard-coded ritual).
    """
    step = _step(CoreFactView())
    assert step.kind is StepKind.PROPOSE_FINISH, (
        "the Runtime imposed a verification ritual Core did not ask for (§14)"
    )


# ======================================================================================
# §40 — carry-forward: the step vocabulary and the completion boundary are unchanged
# ======================================================================================


def test_r3_40_the_step_kinds_are_still_exactly_six():
    """§40 + §6: R3 must not have added a seventh step kind."""
    assert len(StepKind) == 6, f"found {len(StepKind)} step kinds: {sorted(k.value for k in StepKind)}"


def test_r3_40_no_new_primitive_was_introduced():
    """§7/§48: Candidate D is still six primitives. R3 must add none.

    Measured by module inventory: R3 added fields, a term kind, a rule and an event kind — no new
    coordinator type. Any *Manager / Sensorium / Hypervisor / Verifier would fail here.

    **R6 extends the forbidden set by name, because R6 is exactly the round that would want one.**
    The R6 brief §2 forbids `DelegationManager`, `SubagentManager`, `MultiAgentManager`,
    `ChildManager`, `AuthorityManager` and `ResearchManager` as the seventh primitive wearing a
    convenience name, and R6's features are required to live in functions, projections, typed
    Runtime control state and the existing Broker / Log / Scheduler. Naming them here means the
    rule is enforced against the module inventory rather than described in a docstring — and the
    absence is a real absence: `delegation.py` *mentions* `DelegationManager` only to say it does
    not exist, which this check (module names, not text) correctly does not count.
    **R7 extends the forbidden set by name, for the same reason R6 did.** The R7 brief §0 forbids
    `ProviderManager`, `ModelManager`, `StreamManager`, `TokenManager` and `RetryManager` as the
    seventh primitive wearing a provider-shaped name, and requires provider-specific work to live
    behind `ModelAdapter` as data (a `ProviderSpec`) plus functions. The absence is a real absence:
    `providers.py` *mentions* `ProviderManager` only in a docstring saying it does not exist, and this
    check counts module and class names, not text.
    """
    import pathlib

    runtime_dir = pathlib.Path(__file__).resolve().parents[2] / "src" / "zonghe_runtime" / "runtime"
    modules = {p.stem for p in runtime_dir.glob("*.py") if p.stem != "__init__"}
    forbidden = {
        "verificationmanager", "gatemanager", "debtmanager", "revalidationmanager",
        "feedbackmanager", "proofmanager", "sensorium", "hypervisor",
        "runtimigateevaluator", "runtimeadmissibility", "localverificationresult",
        # R6 §2 — the delegation-shaped seventh primitives, forbidden by name.
        "delegationmanager", "subagentmanager", "multiagentmanager", "childmanager",
        "authoritymanager", "researchmanager",
        # R7 §0 — the provider-shaped seventh primitives, forbidden by name.
        "providermanager", "modelmanager", "streammanager", "tokenmanager", "retrymanager",
    }
    offenders = modules & forbidden
    assert not offenders, f"§7/§12 forbid these as types; found modules {sorted(offenders)}"

    # And no production class may carry one of those names either: a manager hidden inside an
    # existing module would be the same defect with a less visible address.
    import ast

    banned_classes = {
        "DelegationManager", "SubagentManager", "MultiAgentManager", "ChildManager",
        "AuthorityManager", "ResearchManager",
        # R7 §0.
        "ProviderManager", "ModelManager", "StreamManager", "TokenManager", "RetryManager",
    }
    found: list[str] = []
    for path in sorted(runtime_dir.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        found += [
            f"{path.name}:{node.lineno} {node.name}"
            for node in ast.walk(tree)
            if isinstance(node, ast.ClassDef) and node.name in banned_classes
        ]
    assert not found, f"R6 §2 forbids these classes; found {found}"

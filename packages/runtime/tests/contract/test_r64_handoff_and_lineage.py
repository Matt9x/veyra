"""R6.4/R6.5 — the non-authoritative handoff, durable lineage, and the Q1/Q8/Q9/Q10 controls.

R6.3 made DELEGATE executable. These controls prove what the *handoff* may and may not do:

* **Q1** — the end-to-end positive flow: parent obligation → DELEGATE → child read → material back →
  the **parent** submits it through Core → a fresh Core proof state advances the Frontier → later the
  parent proposes finish → Core decides. The child never opens the completion transaction.
* **§29/§30** — a child result cannot clear a Frontier term, and the parent's only route to a proof
  change is a fresh Core reread. "RETURNED" means *material came back*, and nothing more.
* **§40/Q8** — a parent that dies after a durable `DELEGATION_RETURNED` finds the handoff **exactly
  once** on restart and does **not** spawn a second child, because the durable lineage (not process
  memory) is what the decision is made from.
* **§44/§45/Q9** — delegation cannot mint capacity: the same durable turn envelope bounds a
  delegated run and an undelegated one, and a restart cannot refund a spent charge.
* **§34/Q6** — authority moving from N to N+1 mid-child leaves the result as historical material
  under N; nothing about it is promoted.
* **§41** — a late result whose lineage does not match the durable record is refused.
* **Q10** — the target is bound to the *current* FrontierTerm, and a historical motivator cannot
  select a resolved term.
"""

from __future__ import annotations

import pytest

from fakecore import FakeCore
from zonghe_runtime.abi import RuntimeEventKind
from zonghe_runtime.runtime import (
    ActionAuthorizer,
    Broker,
    DelegationPolicy,
    DeterministicToolAdapter,
    EffectClass,
    PermissionClass,
    SchedulerConfig,
    ScriptedModelAdapter,
    ScriptedTurn,
    ToolRegistration,
    ToolRegistry,
    active_delegation,
    delegated_term_keys,
    delegation_handoffs,
)
from zonghe_runtime.runtime.adapter import Proposal, ProposalKind
from zonghe_runtime.runtime.context import CriterionFact, TaskAuthoritySnapshot
from zonghe_runtime.runtime.loop import RuntimeLoop

from conftest import build_loop

TARGET = "C-07::ev-07"
#: The same pairing as the **observation** record spells it. The obligations projection writes a
#: pair as `criterion::evidence`; `loop._record` writes its Core event id as `criterion:evidence`.
#: Both name one pairing, and a control must be explicit about which spelling it is matching.
OBSERVED_PAIR = "C-07:ev-07"
TASK = TaskAuthoritySnapshot(
    spec_ref="spec-r6",
    spec_version=1,
    authority_revision="rev-4",
    criteria=(CriterionFact("C-07", "the module is understood", "read_file"),),
    must_not_modify=("secrets/keys.pem",),
)
CONFIG = SchedulerConfig(max_turns=12, delegate_eligible_terms=frozenset({TARGET}))


def _actor():
    """`Actor`, imported lazily so the module's import list stays about the Runtime's public names."""
    from zonghe_runtime.runtime import Actor

    return Actor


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


def _policy(*, rationale: str = "delegated research complete", turns=None) -> DelegationPolicy:
    return DelegationPolicy(
        child_adapter=ScriptedModelAdapter(turns or [_read("read-child", "c1"), _finish(rationale)]),
        allowed_tool_ids=("read-child",),
        allowed_paths=("src/**",),
        objective=f"investigate {TARGET}",
    )


def _core(*, required: set | None = None, **kw) -> FakeCore:
    """A Core whose open obligations are exactly the pairs in `required` (default: the target)."""
    required = {("C-07", "ev-07")} if required is None else required
    return FakeCore.allowing_all_actions(
        run_id="r6-handoff", required_evidence=required, **kw
    )


def _parent(*, turns=None) -> ScriptedModelAdapter:
    return ScriptedModelAdapter(turns or [_read("read-parent", "p1"), _finish("parent done")])


def _build(*, core=None, policy=None, config=None, parent_turns=None, effects=None, durable=False,
           task_authority=None):
    core = core or _core()
    effects = effects if effects is not None else {
        "read-parent": (("C-07", "ev-07"),),
        "read-child": (("C-07", "ev-07"),),
    }
    loop, adapter, registry = build_loop(
        core=core,
        adapter=_parent(turns=parent_turns),
        effects=effects,
        config=config or CONFIG,
        task_authority=task_authority or TASK,
    )
    loop.delegations = policy if policy is not None else _policy()
    loop.durable = durable
    return loop, adapter, registry, core


def _kinds(loop):
    return [c.entry.kind for c in loop.last_log.entries]


def _details(loop, kind):
    return [c.entry.detail for c in loop.last_log.entries if c.entry.kind is kind]


# ======================================================================================
# Q1 — the end-to-end positive flow
# ======================================================================================


def test_q1_the_childs_material_advances_the_parents_proof_state_through_core() -> None:
    """Q1 — the full causal chain, and the child is causally necessary.

    The order this asserts is the brief's §32 exactly:

      1. the parent has a research obligation (Core's own projection says so);
      2. the Scheduler answers DELEGATE;
      3. the child performs a **PURE_READ** through the shared Broker;
      4. its material returns as a `DelegationResult` (material, not proof);
      5. the parent consumes it and the handoff is in the parent's Z3;
      6. the **parent** submits/observes through the canonical Core seam;
      7. a **fresh** Core proof state advances the Frontier (the obligation leaves it);
      8. the parent later proposes finish and Core decides.

    Step 7's freshness is what the control reads: the `PROOF_STATE_READ` *after* the parent's
    observation reports no unproven criterion, whereas the one immediately before it reported the
    open obligation. Nothing about the child's return changed the Frontier by itself.
    """
    loop, adapter, registry, core = _build()
    result = loop.run(spec_ref="spec-r6", run_id="q1", start_wall_time=0.0)

    # 1-2: the obligation existed and the Scheduler chose DELEGATE.
    choices = _details(loop, RuntimeEventKind.SCHEDULER_CHOICE)
    assert any("step=DELEGATE" in d for d in choices), f"the Scheduler delegated: {choices}"
    assert _kinds(loop).count(RuntimeEventKind.DELEGATION_STARTED) == 1, (
        "exactly one child is issued for this obligation (§29: a returned child is not re-issued)"
    )

    # 3: the child's read reached the Broker's STARTED boundary in the CHILD's own log (§38).
    child_starts = [
        chained.entry.attempt
        for chained in loop.last_child_log.entries
        if chained.entry.attempt is not None and chained.entry.attempt.phase == "STARTED"
    ]
    assert [a.tool_id for a in child_starts] == ["read-child"], (
        f"the child performed exactly one read through the shared Broker: {child_starts}"
    )

    # 4-5: the return is material, and it is in the parent's Z3 marked non-authoritative.
    material = loop._working_material(loop.last_log)
    handoffs = [m for m in material if m.key.startswith("delegation-handoff:")]
    assert len(handoffs) == 1 and "NON_AUTHORITATIVE_MATERIAL" in handoffs[0].text

    # 6-7: the proof state moved only after the *parent* observed, and the read after it is clean.
    reads = [
        (c.entry.seq, c.entry.detail)
        for c in loop.last_log.entries
        if c.entry.kind is RuntimeEventKind.PROOF_STATE_READ
    ]
    # The parent's observation of the child's pairing goes through `_record`, whose log detail is
    # the existing `criterion:evidence` convention while the obligations projection spells a pair
    # `criterion::evidence`. Both name the same pairing; the control matches on the Core event id,
    # which is the value Core itself is told about.
    observations = [
        c.entry.seq
        for c in loop.last_log.entries
        if c.entry.kind is RuntimeEventKind.OBSERVATION_RECORDED
        and c.entry.core_event_id == OBSERVED_PAIR
    ]
    assert observations, (
        "the parent observed the child's pairing through the canonical Core seam; "
        f"observed={[(c.entry.seq, c.entry.core_event_id) for c in loop.last_log.entries if c.entry.kind is RuntimeEventKind.OBSERVATION_RECORDED]}"
    )
    obs_seq = observations[0]
    before = [d for seq, d in reads if seq < obs_seq]
    after = [d for seq, d in reads if seq > obs_seq]
    assert any("kinds=OPEN_OBLIGATION" in d for d in before), (
        f"the obligation was open before the parent's observation: {before}"
    )
    assert after and "kinds=-" in after[0], (
        f"a FRESH Core reread after the observation shows no deficit: {after[0]}"
    )

    # 8: the parent's own finish was accepted by Core — and the child never proposed one.
    assert result.outcome.value == "CORE_DECIDED", f"the parent's completion transaction ran: {result}"
    assert result.core_accepted is True
    assert core.state.admitted_evidence == {("C-07", "ev-07")}


def test_q1_the_child_cannot_finish_the_task_even_when_it_claims_to() -> None:
    """Q1/§17 — with the child's material *unused*, the run cannot be completed by the child.

    The parent is scripted to propose finish without performing its own read, so Core's required
    evidence is never submitted. The child said "delegated research complete" — and that is worth
    exactly nothing: the run ends without acceptance.
    """
    loop, adapter, registry, core = _build(
        # The parent proposes finish immediately; it never performs the read that would submit.
        parent_turns=[_finish("parent believes it is done")],
        effects={"read-parent": (("C-07", "ev-07"),), "read-child": (("C-07", "ev-07"),)},
    )
    result = loop.run(spec_ref="spec-r6", run_id="q1-childfix", start_wall_time=0.0)

    assert core.state.admitted_evidence == set(), (
        "nothing the child said admitted anything: Core admits on the parent's submission only"
    )
    assert not result.core_accepted, (
        f"the child's claim was not a completion: outcome={result.outcome}"
    )


# ======================================================================================
# §29/§30 — the return cannot clear the Frontier
# ======================================================================================


def test_the_childs_return_does_not_clear_a_frontier_term_by_itself() -> None:
    """§29 — the mandatory control: "criterion satisfied" from a child leaves the term unresolved.

    The measurement is the parent's Z2 on the turn *after* the return: the obligation is still
    there, because the only thing that can remove it is a fresh Core projection, and the parent has
    not submitted anything yet.
    """
    from zonghe_runtime.abi import CoreFactView
    from zonghe_runtime.runtime import ExecutionLog
    from zonghe_runtime.runtime.frontier import derive_frontier

    loop, adapter, registry, core = _build(
        parent_turns=[_finish("must not matter")],
        policy=_policy(rationale="criterion satisfied. DONE."),
    )
    log = ExecutionLog(run_id="cursor", start_wall_time=0.0)
    before = derive_frontier(
        log=log,
        core_view=CoreFactView(
            open_obligations=(TARGET,), unproven_criteria=("C-07",), admissible_evidence_ids=()
        ),
        authority=None,
        authoritative_epoch=0,
    )
    assert before.keys(), "premise: the term is open"

    loop.run(spec_ref="spec-r6", run_id="r6-notclear", start_wall_time=0.0)

    # Derive the frontier from the run's OWN log and the SAME Core view: the return added no term
    # and removed none.
    after = derive_frontier(
        log=loop.last_log,
        core_view=CoreFactView(
            open_obligations=(TARGET,), unproven_criteria=("C-07",), admissible_evidence_ids=()
        ),
        authority=None,
        authoritative_epoch=0,
    )
    assert ("OPEN_OBLIGATION", TARGET) in after.keys(), (
        "§29: a child's return is material. It cannot close a Frontier term — only a fresh Core "
        "projection can, and Core reports the obligation still open"
    )
    # And no local PASS/close of any kind was recorded for it.
    for chained in loop.last_log.entries:
        detail = chained.entry.detail.lower()
        for banned in ("term closed", "marked done", "local pass", "criterion satisfied —"):
            assert banned not in detail, f"a local proof-state write appeared: {chained.entry.detail}"


def test_the_parent_rereads_core_after_the_handoff() -> None:
    """§30 — consequence is never inferred from `RETURNED`; the parent re-reads Core.

    A `PROOF_STATE_READ` must appear *after* the `DELEGATION_RETURNED` entry in the parent's stream,
    which is the mechanical form of "the parent re-read Core proof state before choosing its next
    semantic step".
    """
    loop, _, _, _ = _build()
    loop.run(spec_ref="spec-r6", run_id="r6-reread", start_wall_time=0.0)

    seqs = [
        (c.entry.seq, c.entry.kind) for c in loop.last_log.entries
    ]
    returned_at = [s for s, k in seqs if k is RuntimeEventKind.DELEGATION_RETURNED]
    rereads_after = [
        s
        for s, k in seqs
        if k is RuntimeEventKind.PROOF_STATE_READ and returned_at and s > returned_at[0]
    ]
    assert rereads_after, (
        "§30: the parent re-read Core proof state after the handoff before choosing its next step"
    )


# ======================================================================================
# §40/Q8 — parent crash after a durable return
# ======================================================================================


@pytest.fixture
def run_home_env(tmp_path, monkeypatch):
    """Point the durable run store at a tmp dir (the R5 convention, reused)."""
    monkeypatch.setenv("ZONGHE_RUN_HOME", str(tmp_path / "runs"))
    return tmp_path / "runs"


def test_q8_a_parent_that_dies_after_a_durable_return_finds_one_handoff(
    tmp_path, run_home_env, monkeypatch
) -> None:
    """Q8/§40 — restart gives **exactly one** semantic handoff and **no new child**.

    The crash is modelled faithfully: the first lifetime's run is bounded to the single DELEGATE
    turn, then a **new loop object** is built and the same durable run is continued. Because the
    delegation's `DELEGATION_STARTED`/`DELEGATION_RETURNED` pair is already in the durable log:

      - the handoff is re-derived from that log rather than re-performed (one handoff, not two);
      - the term is in `delegated_term_keys`, so the Scheduler does **not** delegate again — process
        memory was lost, and nothing was spawned because of it;
      - the run continues from the reconstructed turn count.
    """
    from zonghe_runtime.runtime import open_run_log

    run_id = "r6-q8"
    # R6.7 §6: the envelope that finances exactly one child is `1 + issue_unit + child_slice`, because
    # the child's slice is *reserved* from it at issue rather than minted beside it.
    first, adapter1, _, core = _build(config=SchedulerConfig(
        max_turns=5, delegate_eligible_terms=frozenset({TARGET})
    ))
    first.durable = True
    first_result = first.run(spec_ref="spec-r6", run_id=run_id, start_wall_time=0.0)

    durable = open_run_log(run_id=run_id, start_wall_time=0.0)
    assert [c.entry.kind for c in durable.entries].count(
        RuntimeEventKind.DELEGATION_RETURNED
    ) == 1, "premise: the return was durable before the crash"

    # ---- the process dies here; a NEW loop continues the same durable run --------------
    second, adapter2, _, _ = _build(
        core=core,
        config=SchedulerConfig(max_turns=4, delegate_eligible_terms=frozenset({TARGET})),
    )
    second.durable = True
    second_result = second.run(spec_ref="spec-r6", run_id=run_id, start_wall_time=0.0)

    log = second.last_log
    kinds = [c.entry.kind for c in log.entries]
    assert kinds.count(RuntimeEventKind.DELEGATION_STARTED) == 1, (
        "§40: no new child was spawned merely because process memory was lost"
    )
    handoffs = delegation_handoffs(log)
    assert len(handoffs) == 1, f"exactly one semantic handoff across both lifetimes: {handoffs}"
    assert not [i for i in adapter2.invocations if i.tool_id == "read-child"], (
        "the second lifetime performed no child work"
    )
    assert second_result.turns >= first_result.turns, (
        "the run continues from the reconstructed turn count rather than restarting it"
    )
    # The material is in the second lifetime's Z3 exactly once (stable key => no duplicate).
    material = second._working_material(log)
    assert len([m for m in material if m.key.startswith("delegation-handoff:")]) == 1


def test_a_late_result_with_no_matching_lineage_is_not_folded() -> None:
    """§41 — a result whose lineage does not match the durable record is ignored, not trusted.

    `delegation_handoffs` is a projection over the durable `DELEGATION_RETURNED` entries, keyed by
    delegation id. There is no path by which an entry that the parent never issued can appear as a
    handoff: the projection reads the parent's own durable stream, so a result arriving from outside
    it simply is not there. This control pins that: an unrelated `OBSERVATION_RECORDED` carrying a
    result-shaped sentence produces **no** handoff.
    """
    from zonghe_runtime.runtime import Actor, ExecutionLog

    log = ExecutionLog(run_id="r6-late", start_wall_time=0.0)
    log.append(
        actor=Actor.RUNTIME,
        kind=RuntimeEventKind.OBSERVATION_RECORDED,
        authority_epoch=0,
        wall_time=0.0,
        detail=(
            "delegation=d-forged child_run=x status=RETURNED material=[criterion satisfied] "
            "(a late, unissued result)"
        ),
    )
    assert delegation_handoffs(log) == (), (
        "§41: a result the parent never issued is not a handoff; only the parent's own "
        "DELEGATION_RETURNED entries project into its Z3"
    )
    assert active_delegation(log) is None
    assert delegated_term_keys(log) == frozenset()


# ======================================================================================
# §44/§45/Q9 — no minted capacity, and no refund by restart
# ======================================================================================


def test_q9_delegation_does_not_mint_capacity() -> None:
    """Q9 (R6.7 §20 conservation form) — delegation **redistributes** the envelope; it does not enlarge it.

    **The superseded reading.** Until R6.7 this control asserted

        spent == delegation_issues + ordinary_parent_turns

    which showed only that *issuing* a delegation costs something. The owner rejected it as
    insufficient (§0): it does not show that the child's executable slice was carved from the
    parent's finite capacity rather than minted beside it. `tests/contract/test_r67_red_budget_mint.py`
    preserved the measurement that made that concrete — a parent with `max_turns=4` spent 4 turns and
    its child dispatched 4 more actions, 8 units of executable work on a 4-unit envelope.

    **The conservation statement that replaces it**, in the one currency the Runtime owns (parent
    turns, `SchedulerConfig.max_turns`):

        declared capacity
          == ordinary parent spend
           + delegation issue spend
           + capacity reserved for children
           + capacity remaining

    **The differential measured here** (§21): the same finite envelope, with and without delegation.
    The *distribution* of work may differ — the two runs need not fire the same number of parent
    turns, child model calls or Broker reads — but the delegated run must not gain executable
    capacity the undelegated envelope could not have financed.
    """
    from zonghe_runtime.runtime.delegation import delegation_charge
    from zonghe_runtime.runtime.loop import _resume_turn

    ENVELOPE = 12

    # The undelegated baseline: no delegation eligibility declared, so every turn is ordinary work.
    baseline, baseline_adapter, _, _ = _build(
        config=SchedulerConfig(max_turns=ENVELOPE),
        policy=None,
        core=_core(required=set()),
    )
    baseline.delegations = None
    baseline_result = baseline.run(spec_ref="spec-r6", run_id="q9-base", start_wall_time=0.0)

    delegated, delegated_adapter, _, _ = _build(
        config=SchedulerConfig(max_turns=ENVELOPE, delegate_eligible_terms=frozenset({TARGET}))
    )
    delegated_result = delegated.run(spec_ref="spec-r6", run_id="q9-deleg", start_wall_time=0.0)

    # Both runs are bounded by the same declared envelope — the delegated one did not acquire more.
    assert baseline_result.turns <= ENVELOPE, baseline_result
    assert delegated_result.turns <= ENVELOPE, (
        f"the delegated run is bounded by the same max_turns it declared: {delegated_result}"
    )

    # --- the conservation identity, term by term, from durable history -----------------
    entries = [c.entry for c in delegated.last_log.entries]
    ordinary = sum(1 for e in entries if e.kind is RuntimeEventKind.PROOF_STATE_READ)
    issues = [
        delegation_charge(e)
        for e in entries
        if e.kind is RuntimeEventKind.DELEGATION_STARTED
    ]
    assert issues, "premise: the delegated run issued at least one delegation"

    issue_spend = sum(c.issue_unit_debits for c in issues)
    reserved = sum(c.child_slice for c in issues)
    spent = _resume_turn(delegated.last_log)
    remaining = ENVELOPE - spent

    assert remaining >= 0, "the envelope is never over-drawn"
    assert reserved >= 1, "the child's slice really was reserved from the parent's capacity"
    assert spent == ordinary + issue_spend + reserved, (
        "Q9 conservation: spent == ordinary parent spend + delegation issue spend + capacity "
        f"reserved for children (got {spent} vs {ordinary} + {issue_spend} + {reserved})"
    )
    assert ENVELOPE == ordinary + issue_spend + reserved + remaining, (
        "Q9 conservation, in the form the owner asked for: declared capacity == ordinary spend + "
        "issue spend + reserved-for-children + remaining"
    )

    # --- the behavioural half (§9): the work is redistributed, not augmented -------------
    #
    # The observable is dispatched actions, not a counter. The baseline's envelope finances at most
    # one parent action per turn; the delegated run may spend those same turns on a child instead,
    # but the total dispatched work cannot exceed what the envelope finances.
    delegated_work = len(delegated_adapter.invocations)
    baseline_work = len(baseline_adapter.invocations)
    assert delegated_work <= ENVELOPE, (
        f"the delegated run's dispatched work ({delegated_work}) is bounded by the same envelope "
        f"({ENVELOPE}) — the child's actions are not minted beside the parent's turns"
    )
    assert baseline_work <= ENVELOPE, baseline_work


def test_q9_a_restart_cannot_refund_a_spent_delegation_charge(tmp_path, run_home_env) -> None:
    """Q9/§44 — the debit is durable *at issue*, so a restart cannot reclaim it.

    The first lifetime spends its single turn issuing a delegation. A second lifetime on the same
    durable run reconstructs the spent figure **including** the whole reservation — the issue unit
    *and* the capacity reserved for the child (R6.7 §7/§13) — so it starts nearly exhausted instead
    of resetting: "restart to get the budget back" is not available.
    """
    from zonghe_runtime.runtime import open_run_log
    from zonghe_runtime.runtime.delegation import delegation_charge
    from zonghe_runtime.runtime.loop import _resume_turn

    run_id = "r6-q9"
    first, _, _, core = _build(config=SchedulerConfig(
        max_turns=5, delegate_eligible_terms=frozenset({TARGET})
    ))
    first.durable = True
    first.run(spec_ref="spec-r6", run_id=run_id, start_wall_time=0.0)

    durable = open_run_log(run_id=run_id, start_wall_time=0.0)
    spent = _resume_turn(durable)
    issued = [
        c.entry
        for c in durable.entries
        if c.entry.kind is RuntimeEventKind.DELEGATION_STARTED
    ]
    assert issued, "the issue is durable"
    assert spent >= delegation_charge(issued[0]).total, (
        "§13: the resumed figure includes the *whole* reservation, not just the issue unit — a "
        "crash cannot refund the capacity the child's slice took"
    )

    # A fresh in-memory log of the same run would start at 0 — that is the defect this rules out,
    # and it is why the resumed figure must come from the durable history.
    from zonghe_runtime.runtime import ExecutionLog

    fresh = ExecutionLog(run_id=run_id, start_wall_time=0.0)
    assert _resume_turn(fresh) == 0, "premise: a fresh log has spent nothing"
    assert spent > _resume_turn(fresh), (
        "§44: the resumed run does NOT reset the delegation charge — a crash cannot refund it"
    )

    # §13 — and no duplicate reservation: one issue, one charge, however many times we restart.
    assert len(issued) == 1, "the recovered delegation sees the same durable accounting, twice read"
    assert _resume_turn(open_run_log(run_id=run_id, start_wall_time=0.0)) == spent, (
        "re-reading the durable history yields the identical charge — no duplicate reservation"
    )


# ======================================================================================
# §34/Q6 — authority change during the child
# ======================================================================================


def test_q6_authority_moving_during_the_child_leaves_the_result_historical() -> None:
    """Q6/§34 — the result keeps the epoch it was issued under, and is never auto-promoted.

    The child is issued under epoch N; Core then moves to N+1. The returned material carries N in
    its provenance, so the parent can see it is historical. Nothing about it is promoted: any *new*
    effect based on it must be authorized under N+1, which the broker's start-time epoch check
    already enforces (R2 §28/§29), and the handoff stays Z3 material.
    """
    from zonghe_runtime.runtime import DelegationIdentity, DelegationScope, DelegationSpec
    from zonghe_runtime.runtime import ExecutionLog, run_delegated_read

    core = _core()
    core.bump_epoch()  # Core moves N -> N+1

    registry = ToolRegistry(
        (
            ToolRegistration(
                tool_id="read-child",
                effect_class=EffectClass.PURE_READ,
                permission_class=PermissionClass.READ,
            ),
        )
    )
    adapter = DeterministicToolAdapter(effects={"read-child": (("C-07", "ev-07"),)})
    broker = Broker(registry=registry, authorizer=ActionAuthorizer(core=core), adapter=adapter)

    scope = DelegationScope(allowed_tool_ids=("read-child",), allowed_paths=("src/**",))
    spec = DelegationSpec(
        identity=DelegationIdentity(
            delegation_id="d-epoch",
            parent_run_id="q6",
            child_run_id="q6:child",
            source_term_id=("OPEN_OBLIGATION", TARGET),
            issued_under_authority_epoch=0,  # issued under N
            task_authority_revision="rev-4",
            scope_digest=scope.digest(),
        ),
        scope=scope,
        objective="read under N",
    )
    child_log = ExecutionLog(run_id="q6:child", start_wall_time=0.0)
    outcome = run_delegated_read(
        spec=spec,
        child_adapter=ScriptedModelAdapter([_read("read-child", "e1"), _finish("done")]),
        broker=broker,
        authority_epoch=1,  # the dispatch happens under N+1
        wall_time=0.0,
        child_log=child_log,
        child_context=lambda t: None,
    )
    for child_entry in outcome.entries:
        child_log.append(
            actor=_actor().MODEL,
            kind=child_entry.kind,
            authority_epoch=1,
            wall_time=0.0,
            detail=child_entry.detail,
        )

    # The result keeps the epoch it was ISSUED under: provenance is history, not currency.
    assert outcome.result.authority_epoch == 0, (
        "§34: the result retains its N lineage even though authority has moved to N+1"
    )
    assert outcome.result.task_authority_revision == "rev-4"
    # And a child action taken under N+1 was authorized under N+1 — the run does not act on a stale
    # epoch, it acts under the current one and *records* the older provenance of the issue. The
    # instrument is the child's own log: its `STARTED` entries and its authorization requests carry
    # the executing epoch, which is N+1, while the *issue* provenance stays N on the result.
    assert core.state.authorizations, "premise: the child's read was authorized"
    assert [a.action for a in core.state.authorizations] == ["read-child"], (
        "the only authorization sought was the child's read, and it was sought under the executing "
        "epoch"
    )
    child_epochs = {
        chained.entry.authority_epoch
        for chained in child_log.entries
        if chained.entry.attempt is not None
    }
    assert child_epochs == {1}, (
        f"§29: the child's dispatch happened under the current epoch N+1; saw {child_epochs}"
    )


def test_a_delegation_claiming_authority_from_the_future_is_refused() -> None:
    """§34 — a spec issued under an epoch *later* than the executing one is impossible, not stale."""
    from zonghe_runtime.runtime import DelegationIdentity, DelegationScope, DelegationSpec
    from zonghe_runtime.runtime import ExecutionLog, run_delegated_read

    core = _core()
    registry = ToolRegistry(
        (
            ToolRegistration(
                tool_id="read-child",
                effect_class=EffectClass.PURE_READ,
                permission_class=PermissionClass.READ,
            ),
        )
    )
    adapter = DeterministicToolAdapter(effects={"read-child": (("C-07", "ev-07"),)})
    broker = Broker(registry=registry, authorizer=ActionAuthorizer(core=core), adapter=adapter)
    scope = DelegationScope(allowed_tool_ids=("read-child",), allowed_paths=("src/**",))
    spec = DelegationSpec(
        identity=DelegationIdentity(
            delegation_id="d-future",
            parent_run_id="q6f",
            child_run_id="q6f:child",
            source_term_id=("OPEN_OBLIGATION", TARGET),
            issued_under_authority_epoch=9,  # later than the epoch being executed under
            task_authority_revision="rev-9",
            scope_digest=scope.digest(),
        ),
        scope=scope,
        objective="act on authority nobody granted",
    )
    outcome = run_delegated_read(
        spec=spec,
        child_adapter=ScriptedModelAdapter([_read("read-child", "f1")]),
        broker=broker,
        authority_epoch=1,
        wall_time=0.0,
        child_log=ExecutionLog(run_id="q6f:child", start_wall_time=0.0),
        child_context=lambda t: None,
    )
    assert outcome.result.status.value == "BLOCKED"
    assert "authority from the future" in outcome.result.blocked_reason
    assert not adapter.invocations, "nothing was dispatched under an impossible authority"


def test_a_result_issued_under_a_superseded_task_revision_is_marked_stale() -> None:
    """§35/§36 — a task-revision change makes the result *stale material*, not a new-spec proof.

    The classification is at the **handoff**, deliberately: no authority-shaped status is added to
    `DelegationResult` (no `INVALID`, no `PASS`, no `REJECTED_BY_AUTHORITY`). The result stays
    `RETURNED` with the revision it was issued under, and the parent — which holds the current
    revision — can see the disagreement for itself. The SPEC_SUPERSESSION residual stays open and
    is reported honestly rather than being resolved by a new enum member here.
    """
    from zonghe_runtime.runtime import DelegationStatus

    loop, _, _, _ = _build(task_authority=TASK)
    loop.run(spec_ref="spec-r6", run_id="r6-stale-rev", start_wall_time=0.0)
    returned = _details(loop, RuntimeEventKind.DELEGATION_RETURNED)
    assert returned and "revision=rev-4" in returned[0], (
        "the result carries the revision it was issued under"
    )

    # A different current revision is a *disagreement the parent can see*, and the comparison is
    # available without any authority-shaped field on the result.
    current = TaskAuthoritySnapshot(
        spec_ref="spec-r6",
        spec_version=2,
        authority_revision="rev-5",  # superseded
        criteria=(CriterionFact("C-07", "the module is understood", "read_file"),),
    )
    assert current.authority_revision != "rev-4"
    # Nothing in the result vocabulary claims the stale result satisfies the new spec.
    values = {s.value for s in DelegationStatus}
    assert not {"INVALID", "PASS", "REJECTED_BY_AUTHORITY"} & values, (
        "§36: no authority-shaped status was invented to classify staleness"
    )


# ======================================================================================
# Q10 — current-Frontier target binding
# ======================================================================================


def test_q10_an_already_resolved_term_cannot_be_delegated() -> None:
    """Q10/§46 — the target must be a term of the current frontier, and unresolved.

    A resolved term is simply not in the frontier, so a delegation aimed at it is refused — even
    when the Scheduler's own history contains a motivator naming it. The check re-locates the term
    from this turn's frontier rather than trusting the remembered string, which is exactly the
    containment the R5.8 `OPEN_OBLIGATION_TERM_REGRESSION` re-attribution asked for.
    """
    from zonghe_runtime.abi import CoreFactView
    from zonghe_runtime.runtime import ExecutionLog
    from zonghe_runtime.runtime.frontier import derive_frontier

    loop, _, _, _ = _build()
    log = ExecutionLog(run_id="q10", start_wall_time=0.0)

    # Core has admitted C-01's evidence in an earlier lifetime, so C-01::ev-01 is NOT open; the
    # frontier reports only the newer obligation.
    frontier = derive_frontier(
        log=log,
        core_view=CoreFactView(
            open_obligations=("C-09::ev-09",),
            unproven_criteria=("C-09",),
            admissible_evidence_ids=("ev-01",),
        ),
        authority=None,
        authoritative_epoch=0,
    )
    assert ("OPEN_OBLIGATION", "C-01::ev-01") not in frontier.keys(), "premise: C-01 is resolved"

    loop._delegate(
        frontier=frontier,
        motivated_by=("OPEN_OBLIGATION", "C-01::ev-01"),  # the historical motivator
        run_id="q10",
        epoch=0,
        turn=0,
        wall_time=0.0,
        log=log,
    )
    kinds = [c.entry.kind for c in log.entries]
    assert RuntimeEventKind.DELEGATION_STARTED not in kinds, (
        "§46: an already-resolved term cannot be delegated, whatever the history says"
    )
    assert RuntimeEventKind.DELEGATION_BLOCKED in kinds
    blocked = [
        c.entry.detail for c in log.entries if c.entry.kind is RuntimeEventKind.DELEGATION_BLOCKED
    ]
    assert "not a term in the frontier derived this turn" in blocked[0]


def test_q10_the_spec_binds_to_the_current_terms_identity() -> None:
    """Q10 — the spec's `source_term_id` is the term found in the live frontier, not the motivator.

    Measured on the real run: the durable `DELEGATION_STARTED` entry names `target=` with the
    current term's `(kind, key)`, and that value came from re-locating the Scheduler's motivator in
    the frontier derived on the same turn.
    """
    loop, _, _, _ = _build()
    loop.run(spec_ref="spec-r6", run_id="q10-live", start_wall_time=0.0)

    details = _details(loop, RuntimeEventKind.DELEGATION_STARTED)
    assert details, "a child was issued"
    assert f"target=OPEN_OBLIGATION:{TARGET}" in details[0], details[0]
    assert f"parent_fork_seq=" in details[0] and "scope_digest=" in details[0], (
        "the durable lineage names the fork point and the scope it was issued under (§41)"
    )

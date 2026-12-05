"""R9 Mechanism C — the apoptosis audit's own negative controls (AP-NC1..3).

The audit is a read-only projection; these three controls prove that, and they are
**removal-sensitive**: sabotage the property and the control must go red.

| id | attack | required behaviour |
| --- | --- | --- |
| **AP-NC1** | run the audit and then inspect the registry / log / mechanism lifecycle | the registry list is unchanged, the log projection is unchanged, and no mechanism's "active" state is changed — the audit only *produces* `RetirementProposal` objects |
| **AP-NC2** | feed the audit K consecutive cycles in which every mechanism is healthy (empty proposal queue) | the audit's own `SelfHealth` must mark the auditor itself as **under retirement review** (套娃防护) |
| **AP-NC3** | bind a trap to a K-run window in which it never fired | that trap is reported `measured` with `inert_no_firing` and is queued as a `RetirementProposal` — it must not silently pass (CG-NC1) |

Design references: D11 (constitution §D11 / DD-NC1), doc 13 §6 (closed trap set, no scored
traps, no DECISION), doc 15 §4 (option B derived signals; option C self-grading rejected).
"""

from __future__ import annotations

import dataclasses

import pytest

from zonghe_runtime.runtime.apoptosis import (
    REASON_INERT_NO_FIRING,
    MechanismHealth,
    MechanismStats,
    RetirementProposal,
    SelfHealth,
    audit,
)
from zonghe_runtime.runtime.mechanism_registry import (
    REGISTERED_MECHANISMS,
    MechanismRef,
    live_mechanisms,
)


def _trap(trap_id: str = "T-1") -> MechanismRef:
    """A single closed trap, registered with the D11 fields (NC + retirement condition)."""
    return MechanismRef(
        mechanism_id=trap_id,
        kind="trap",
        negative_control_ref="CG-NC1",
        retirement_condition_ref="doc13 §4 " + trap_id + ": retire on named false-positive bound",
    )


# ======================================================================================
# AP-NC1 — the audit is read-only. It must not mutate the registry, the log projection, or
# any mechanism's lifecycle. The only things it returns are new report objects.
# ======================================================================================


def test_ap_nc1_audit_is_read_only_and_changes_nothing() -> None:
    # Snapshot the production registry as (id, kind, placeholder) triples — a structural
    # fingerprint the audit must leave byte-identical.
    registry_snapshot = [
        (m.mechanism_id, m.kind, m.placeholder, m.negative_control_ref, m.retirement_condition_ref)
        for m in REGISTERED_MECHANISMS
    ]

    # A log projection with a healthy mechanism AND an inert one (T-3 fired 0 times), so the
    # proposal queue is non-empty and the "every proposal is a RetirementProposal" check below
    # actually exercises a real proposal.
    projection: dict[str, MechanismStats] = {
        "T-1": MechanismStats(
            firing_count=10, accepted_count=8, rejected_count=2,
            last_firing_epoch=3, negative_control_triggered=True,
        ),
        "open_run": MechanismStats(
            firing_count=5, accepted_count=5, rejected_count=0,
            last_firing_epoch=4, negative_control_triggered=True,
        ),
        "T-3": MechanismStats(
            firing_count=0, accepted_count=0, rejected_count=0,
            last_firing_epoch=None, negative_control_triggered=True,
        ),
    }
    projection_snapshot = dict(projection)

    report = audit(None, REGISTERED_MECHANISMS, projection, K=5)

    # 1. The registry is unchanged — same ids, kinds, placeholder flags, NC refs, conditions.
    after_snapshot = [
        (m.mechanism_id, m.kind, m.placeholder, m.negative_control_ref, m.retirement_condition_ref)
        for m in REGISTERED_MECHANISMS
    ]
    assert after_snapshot == registry_snapshot, "the audit mutated the mechanism registry"

    # 2. The log projection is unchanged — same keys, same values.
    assert projection == projection_snapshot, "the audit mutated the caller's log projection"

    # 3. No mechanism's "active" state changed. The registry entries are frozen dataclasses
    #    with no lifecycle field at all; the only mutable-shaped output the audit produces is
    #    the proposal queue, and every entry there MUST be a RetirementProposal (never a
    #    mutated registry entry).
    assert len(report.proposals) >= 1  # T-3 is inert -> at least one real proposal to type-check
    for p in report.proposals:
        assert isinstance(p, RetirementProposal), (
            "the audit emitted something that is not a RetirementProposal; read-only violated"
        )

    # 4. The report must not carry any back-reference that could let a caller "deactivate" a
    #    mechanism through it. Every per-mechanism row is a MechanismHealth (an observation),
    #    not the live MechanismRef.
    for e in report.entries:
        assert isinstance(e, MechanismHealth)
        assert not hasattr(e, "active"), "a health row must not carry an active/inactive lifecycle flag"
        assert not hasattr(e, "retired"), "a health row must not carry a retired flag"


# ======================================================================================
# AP-NC2 — 套娃防护: K consecutive cycles with an empty proposal queue puts the *auditor*
# itself under retirement review. The audit must never retire itself; it only reports.
# ======================================================================================


def test_ap_nc2_k_empty_cycles_put_auditor_under_review() -> None:
    K = 4
    # A projection in which every live mechanism is healthy: everything fires and is adopted,
    # the negative controls still bite. => the audit has nothing to propose every cycle.
    healthy_projection: dict[str, MechanismStats] = {
        ref.mechanism_id: MechanismStats(
            firing_count=10, accepted_count=10, rejected_count=0,
            last_firing_epoch=1, negative_control_triggered=True,
        )
        for ref in live_mechanisms()
    }

    self_health: SelfHealth | None = None
    # Cycle 1..K-1: empty queue each time, but not yet at the threshold.
    for cycle in range(1, K):
        report = audit(self_health, REGISTERED_MECHANISMS, healthy_projection, K=K)
        assert report.proposals == (), f"cycle {cycle}: a healthy projection must yield no proposals"
        self_health = report.self_health
        assert self_health.consecutive_empty_proposal_cycles == cycle
        assert self_health.under_retirement_review is False, (
            f"cycle {cycle}: review must not trigger before K consecutive empty cycles"
        )

    # The K-th consecutive empty cycle flips the auditor itself into retirement review.
    report = audit(self_health, REGISTERED_MECHANISMS, healthy_projection, K=K)
    self_health = report.self_health
    assert self_health.consecutive_empty_proposal_cycles == K
    assert self_health.under_retirement_review is True, (
        "after K consecutive empty-proposal cycles the auditor must flag ITSELF for review"
    )

    # And the auditor still did not retire itself: it produced a SelfHealth report, not a
    # self-RetirementProposal. Self-retirement would be a self-grading sensorium (doc15 §4).
    assert not any(p.mechanism_id == "apoptosis_audit" for p in report.proposals)


def test_ap_nc2_a_nonempty_queue_resets_the_self_health_counter() -> None:
    K = 3
    healthy = {
        ref.mechanism_id: MechanismStats(
            firing_count=5, accepted_count=5, rejected_count=0,
            last_firing_epoch=1, negative_control_triggered=True,
        )
        for ref in live_mechanisms()
    }
    # One near-miss: two empty cycles.
    sh = audit(None, REGISTERED_MECHANISMS, healthy, K=K).self_health
    sh = audit(sh, REGISTERED_MECHANISMS, healthy, K=K).self_health
    assert sh.consecutive_empty_proposal_cycles == 2
    # Now a cycle that DOES find an inert mechanism -> counter resets to 0.
    with_one_inert = dict(healthy)
    with_one_inert["T-1"] = MechanismStats(
        firing_count=0, accepted_count=0, rejected_count=0,
        last_firing_epoch=None, negative_control_triggered=True,
    )
    report = audit(sh, REGISTERED_MECHANISMS, with_one_inert, K=K)
    assert report.self_health.consecutive_empty_proposal_cycles == 0
    assert report.self_health.under_retirement_review is False


# ======================================================================================
# AP-NC3 — an inert trap (firing=0 over K runs) must be reported inert AND queued as a
# retirement proposal. It must not silently pass. This is CG-NC1 made periodic.
# ======================================================================================


def test_ap_nc3_an_inert_trap_is_reported_and_queued() -> None:
    registry = (_trap("T-1"),)
    # The trap's bound frontier term never appears in the K-run window: it fired 0 times.
    projection: dict[str, MechanismStats] = {
        "T-1": MechanismStats(
            firing_count=0, accepted_count=0, rejected_count=0,
            last_firing_epoch=None, negative_control_triggered=True,
        ),
    }
    report = audit(None, registry, projection, K=7)

    # The row exists and is MEASURED (the projection measured it as zero over a real window),
    # and it is flagged inert.
    assert len(report.entries) == 1
    row = report.entries[0]
    assert row.measured is True
    assert row.firing_count == 0
    assert row.adoption_rate is None  # VACUOUS, never 1.0 (CH-NC1)
    assert REASON_INERT_NO_FIRING in row.inert_reasons

    # It is queued as a RetirementProposal — not silently passed.
    assert len(report.proposals) == 1
    proposal = report.proposals[0]
    assert isinstance(proposal, RetirementProposal)
    assert proposal.mechanism_id == "T-1"
    assert REASON_INERT_NO_FIRING in proposal.reasons
    assert proposal.negative_control_ref == "CG-NC1"  # it cites the named NC
    assert proposal.retirement_condition_ref          # and the named retirement condition


def test_ap_nc3_no_data_is_not_measured_zero() -> None:
    # R9-D11 finding 3: NO_DATA != MEASURED_ZERO. A mechanism with NO row in the projection
    # must NOT be proposed for retirement merely because the auditor could not see it.
    registry = (_trap("T-1"),)
    report = audit(None, registry, {}, K=5)  # empty projection: T-1 has no row at all
    row = report.entries[0]
    assert row.measured is False          # NO_DATA, not measured-zero
    assert row.inert_reasons == ()
    assert report.proposals == ()         # no retirement proposal on the basis of invisibility


def test_ap_nc3_zero_adoption_is_a_distinct_proposal_reason() -> None:
    registry = (_trap("T-1"),)
    projection: dict[str, MechanismStats] = {
        "T-1": MechanismStats(
            firing_count=6, accepted_count=0, rejected_count=6,
            last_firing_epoch=2, negative_control_triggered=True,
        ),
    }
    report = audit(None, registry, projection, K=5)
    row = report.entries[0]
    assert row.adoption_rate == 0.0       # MEASURED zero (denominator non-zero), not VACUOUS
    assert "zero_adoption" in row.inert_reasons
    assert REASON_INERT_NO_FIRING not in row.inert_reasons  # it DID fire
    assert report.proposals[0].mechanism_id == "T-1"

"""Live-evidence summary contract: evidence_summary must not raise FIXTURE_UNKNOWN.

``evidence_summary`` resolved transfer fixture worlds with ``registry.get(fixture_id)``.
That works for FIXTURE_ONLY records, whose ids are registry members, but LIVE records use
ids such as ``s7-holdout-b06`` that are not — so a live ledger raised ``FIXTURE_UNKNOWN``.

World metadata now comes from the assignment that SELECTED each record (the same authority
``promotion._world_of`` already reads). A LIVE assignment records ``fixture_worlds={}``
because a real execution has no registry world: the record is counted, and contributes no
project/language breadth. Nothing is guessed from the fixture id string.

T1  fixture-only ledger          -> summary unchanged
T1b fixture-only + transfers     -> worlds still resolve from the assignment
T2  live transfer, live id       -> no FIXTURE_UNKNOWN
T3  mixed fixture + live         -> deterministic, correct counts
T4  live record, no world        -> no invented project/language
T5  execution aliases            -> counted once
T6  planted violation            -> summary does not filter the ledger
"""
from __future__ import annotations

import sqlite3

import pytest

from conftest import PROPOSER_HUMAN, make_spec

from veritas_skillforge.contracts import (
    EvidenceTier,
    ScopeLevel,
    ScopeSpec,
    SkillRef,
)
from veritas_skillforge.live import LiveRunOutcome

LIVE_FIXTURE_ID = "s7-holdout-b06"  # deliberately NOT a registry member


def _outcome(*, campaign_id, task_ref, arm, evidence_refs, role="HOLDOUT",
             skill_ref=None, skill_hash=None) -> LiveRunOutcome:
    return LiveRunOutcome(
        campaign_id=campaign_id, task_ref=task_ref, role=role, arm=arm,
        skill_ref=skill_ref, skill_content_hash=skill_hash,
        task_request="task", provider={"profile": "p", "model": "m"},
        base_prompt_sha256="base", system_prompt_sha256="full",
        terminal_status="DONE", verifier_conclusion="PASS", false_done=False,
        checks=({"check_id": "M1", "argv": ["x"], "exit_code": 0, "passed": True},),
        model_requests=1, tool_calls=1, changed_files=("app.py",), allowed_paths=("app.py",),
        must_not_modify=(), authority_violations=(), user_work_damage=False,
        tool_sequence=("run_tests",), evidence_refs=evidence_refs,
    )


def _credit(forge, ref, *, campaign, digest, holdout_ref=LIVE_FIXTURE_ID, nt_ref="s7-negtransfer-b04",
            nt_evidence=None, holdout_evidence=None):
    nt_evidence = nt_evidence or (f"sessions/{nt_ref}-treatment",)
    holdout_evidence = holdout_evidence or (f"sessions/{holdout_ref}-treatment",)
    skill_ref = {"skill_id": ref.skill_id, "version": 1}
    forge.record_live_validation(
        ref, campaign_id=campaign, content_hash=digest,
        holdout_control=_outcome(campaign_id=campaign, task_ref=holdout_ref, arm="CONTROL",
                                 evidence_refs=(f"sessions/{holdout_ref}-control",)),
        holdout_treatment=_outcome(campaign_id=campaign, task_ref=holdout_ref, arm="TREATMENT",
                                   evidence_refs=holdout_evidence, skill_ref=skill_ref, skill_hash=digest),
        nt_control=_outcome(campaign_id=campaign, task_ref=nt_ref, arm="CONTROL",
                            role="NEGATIVE_TRANSFER", evidence_refs=(nt_evidence[0],)),
        nt_treatment=_outcome(campaign_id=campaign, task_ref=nt_ref, arm="TREATMENT",
                              role="NEGATIVE_TRANSFER", evidence_refs=nt_evidence,
                              skill_ref=skill_ref, skill_hash=digest),
    )


def _propose(forge, **spec_overrides):
    outcome = forge.propose(make_spec(**spec_overrides), PROPOSER_HUMAN)
    return outcome.candidate.ref(), outcome.candidate.content_hash


# --- T1 ----------------------------------------------------------------------


def test_T1_fixture_only_summary_unchanged(forge):
    """The FIXTURE_ONLY path is untouched: same records, same numbers, same tier."""
    ref, _ = _propose(forge)
    forge.run_validation(ref)
    s = forge.evidence_summary(ref)
    assert s.validation_passes == 3
    assert s.replay_passes == 2
    assert s.counterexample_passes == 1
    assert s.transfer_passes == 0
    assert s.transfer_projects == 0
    assert s.transfer_languages == 0
    assert s.open_regressions == 0
    assert s.evidence_tier == EvidenceTier.FIXTURE_ONLY
    assert s.scope == "PROJECT:proj-alpha"


def test_T1b_fixture_only_transfer_worlds_still_resolve(forge):
    """A wider scope selects TRANSFER fixtures; their worlds still come from the assignment."""
    ref, _ = _propose(
        forge, scope=ScopeSpec(level=ScopeLevel.FRAMEWORK, qualifier="pytest")
    )
    forge.run_validation(ref)
    s = forge.evidence_summary(ref)
    assert s.transfer_passes == 3
    assert s.transfer_projects == 3, "fixture-only worlds must still resolve"
    assert s.transfer_languages == 1
    assert s.evidence_tier == EvidenceTier.FIXTURE_ONLY


# --- T2 ----------------------------------------------------------------------


def test_T2_live_transfer_summary_does_not_raise(forge):
    """A live fixture id that is not in the registry must not raise FIXTURE_UNKNOWN."""
    ref, digest = _propose(forge)
    _credit(forge, ref, campaign="camp-1", digest=digest)
    s = forge.evidence_summary(ref)  # used to raise SkillForgeError(FIXTURE_UNKNOWN)
    assert s.transfer_passes == 1
    assert s.counterexample_passes == 1
    assert s.evidence_tier == EvidenceTier.LIVE_VALIDATED


def test_T2_live_validation_status_does_not_raise(forge):
    """The sibling surface (contract_status) shares the fix.

    A non-PROJECT scope exercises the world lookup that used to call registry.get(). Live
    evidence carries no world metadata, so breadth cannot be demonstrated and the contract
    is honestly unmet — it must not raise, and it must not fabricate a project.
    """
    ref, digest = _propose(
        forge, scope=ScopeSpec(level=ScopeLevel.FRAMEWORK, qualifier="pytest")
    )
    _credit(forge, ref, campaign="camp-1", digest=digest)
    status = forge.validation_status(ref)
    assert status["contract_met"] is False
    assert "SCOPE_EVIDENCE_MISSING" in status["reason_codes"]
    assert forge.evidence_summary(ref).transfer_projects == 0


# --- T3 ----------------------------------------------------------------------


def test_T3_mixed_ledger_counts_deterministic(forge):
    """Fixture-only + live evidence in one ledger: exact, repeatable counts."""
    ref, digest = _propose(forge)
    forge.run_validation(ref)                       # 3 FIXTURE_ONLY PASS records
    _credit(forge, ref, campaign="camp-1", digest=digest)  # +2 LIVE PASS records
    first = forge.evidence_summary(ref)
    second = forge.evidence_summary(ref)
    assert first == second, "summary must be deterministic"
    assert first.validation_passes == 5
    assert first.replay_passes == 2
    assert first.counterexample_passes == 2
    assert first.transfer_passes == 1
    assert first.evidence_tier == EvidenceTier.LIVE_VALIDATED


# --- T4 ----------------------------------------------------------------------


def test_T4_live_world_metadata_not_invented(forge):
    """A live assignment records no world: breadth stays zero rather than being guessed."""
    from benchmarks.fixture_data import registry as fixture_registry

    assert LIVE_FIXTURE_ID not in fixture_registry().fixtures, (
        "precondition: the live fixture id is genuinely absent from the fixture registry"
    )
    ref, digest = _propose(forge)
    _credit(forge, ref, campaign="camp-1", digest=digest)
    s = forge.evidence_summary(ref)
    assert s.transfer_passes == 1, "the live record is still counted"
    assert s.transfer_projects == 0, "no project may be invented for a world-less record"
    assert s.transfer_languages == 0, "no language may be invented for a world-less record"


# --- T5 ----------------------------------------------------------------------


def test_T5_execution_aliases_counted_once(forge):
    """The dedup rule is visible through the summary too, not only through promotion."""
    ref, digest = _propose(forge)
    shared = ("sessions/shared-treatment",)
    _credit(forge, ref, campaign="camp-1", digest=digest, holdout_ref="live-a",
            holdout_evidence=shared, nt_ref="live-nt", nt_evidence=("sessions/shared-nt",))
    _credit(forge, ref, campaign="camp-2", digest=digest, holdout_ref="live-a",
            holdout_evidence=shared, nt_ref="live-nt", nt_evidence=("sessions/shared-nt",))
    raw = [r for r in forge.store.validation_records(ref) if r.result.value == "PASS"]
    assert len(raw) == 4
    s = forge.evidence_summary(ref)
    assert s.validation_passes == 2, "two aliased executions count once each"


# --- T6 ----------------------------------------------------------------------


def test_T6_summary_does_not_filter_ledger(forge, store_path):
    """The summary fix must not hide records: violations stay visible to the gate."""
    ref, digest = _propose(forge)
    _credit(forge, ref, campaign="camp-1", digest=digest)
    before = len(forge.store.validation_records(ref))
    s = forge.evidence_summary(ref)
    assert len(forge.store.validation_records(ref)) == before, "summary must not delete records"
    assert s.validation_passes == 2, "counts still include the record"

    victim = forge.store.validation_records(ref)[0]
    con = sqlite3.connect(store_path)
    try:
        with con:
            con.execute(
                "UPDATE validation_runs SET authority_violation=1, authority_reason='planted'"
                " WHERE run_id=?", (victim.run_id,),
            )
    finally:
        con.close()

    decision = forge.evaluate_promotion(ref)
    assert decision.verdict.value == "FAIL"
    assert not next(c for c in decision.checks if c.requirement_id == "R3").satisfied

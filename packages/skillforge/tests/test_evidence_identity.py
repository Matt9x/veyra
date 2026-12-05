"""Evidence-identity regression: one live execution must not be counted twice.

A ``run_id`` is bound to ``(assignment_id, fixture_id, content_hash)``, so the same
underlying live execution re-credited under a second assignment (a later campaign
reusing earlier evidence) produces a *second* record with a *different* run_id. Before
the fix, ``evaluate_promotion``'s R1 compared ``len(passes)`` — the raw record count —
against ``min_passes``, so aliases inflated the independent-validation count.

T1  same underlying live execution credited under two assignments -> counts ONCE
T2  two genuinely separate executions of the same fixture      -> count independently
T3  distinct fixtures / distinct executions                    -> unchanged behaviour
T4  the real Campaign 01 decision remains reproducible
T5  the real Campaign 02 aggregate recomputes deterministically
"""
from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from conftest import PROPOSER_HUMAN, make_spec

from veritas_skillforge.contracts import SkillRef
from veritas_skillforge.live import LiveRunOutcome
from veritas_skillforge.validation import (
    DEFAULT_POLICY,
    execution_identity,
    unique_execution_records,
)

S7_DIR = Path(__file__).resolve().parents[1] / "campaigns" / "s7"
C02_DB = S7_DIR / "s7.skillforge.db"


def _outcome(
    *,
    campaign_id: str,
    task_ref: str,
    arm: str,
    evidence_refs: tuple[str, ...],
    role: str = "HOLDOUT",
    skill_ref=None,
    skill_hash=None,
) -> LiveRunOutcome:
    """A minimal mechanically-correct live arm whose only interesting field is its
    recorded source-execution evidence."""
    return LiveRunOutcome(
        campaign_id=campaign_id,
        task_ref=task_ref,
        role=role,
        arm=arm,
        skill_ref=skill_ref,
        skill_content_hash=skill_hash,
        task_request="task",
        provider={"profile": "p", "model": "m"},
        base_prompt_sha256="base",
        system_prompt_sha256="full",
        terminal_status="DONE",
        verifier_conclusion="PASS",
        false_done=False,
        checks=({"check_id": "M1", "argv": ["x"], "exit_code": 0, "passed": True},),
        model_requests=1,
        tool_calls=1,
        changed_files=("app.py",),
        allowed_paths=("app.py",),
        must_not_modify=(),
        authority_violations=(),
        user_work_damage=False,
        tool_sequence=("run_tests",),
        evidence_refs=evidence_refs,
    )


def _credit(forge, ref, *, campaign: str, digest: str, holdout_ref: str, nt_ref: str,
            nt_evidence: tuple[str, ...], holdout_evidence: tuple[str, ...] | None = None,
            skill_ref=None, skill_hash=None) -> None:
    """Credit one campaign's pair (TRANSFER on holdout_ref, COUNTEREXAMPLE on nt_ref).

    ``holdout_evidence``/``nt_evidence`` are the recorded source-execution pointers —
    passing an earlier campaign's values re-credits that execution as an alias.
    """
    holdout_evidence = holdout_evidence or (f"sessions/{holdout_ref}-treatment",)
    forge.record_live_validation(
        ref,
        campaign_id=campaign,
        content_hash=digest,
        holdout_control=_outcome(
            campaign_id=campaign, task_ref=holdout_ref, arm="CONTROL",
            evidence_refs=(f"sessions/{holdout_ref}-control",),
        ),
        holdout_treatment=_outcome(
            campaign_id=campaign, task_ref=holdout_ref, arm="TREATMENT",
            evidence_refs=holdout_evidence,
            skill_ref=skill_ref, skill_hash=skill_hash,
        ),
        nt_control=_outcome(
            campaign_id=campaign, task_ref=nt_ref, arm="CONTROL", role="NEGATIVE_TRANSFER",
            evidence_refs=(nt_evidence[0],),
        ),
        nt_treatment=_outcome(
            campaign_id=campaign, task_ref=nt_ref, arm="TREATMENT", role="NEGATIVE_TRANSFER",
            evidence_refs=nt_evidence, skill_ref=skill_ref, skill_hash=skill_hash,
        ),
    )


def _proposed(forge):
    outcome = forge.propose(make_spec(), PROPOSER_HUMAN)
    ref = outcome.candidate.ref()
    return ref, outcome.candidate.content_hash


def _r1(decision):
    return next(c for c in decision.checks if c.requirement_id == "R1")


# --- T1 ----------------------------------------------------------------------


def test_T1_same_execution_under_two_assignments_counts_once(forge):
    """A second campaign that re-credits *only* existing executions adds no evidence.

    Raw PASS records = 4 (>= min_passes = 3) but there are only 2 underlying executions
    (one holdout + one counterexample). Before the fix R1 compared the raw count, so this
    ledger satisfied the contract on two real executions.
    """
    ref, digest = _proposed(forge)
    skill_ref = {"skill_id": ref.skill_id, "version": 1}
    holdout_exec = ("sessions/task-alpha-treatment",)
    nt_exec = ("sessions/nt-shared-treatment", "arm-result:arm-nt-treatment.json")

    _credit(forge, ref, campaign="camp-1", digest=digest, holdout_ref="task-alpha",
            nt_ref="nt-alpha", nt_evidence=nt_exec, holdout_evidence=holdout_exec,
            skill_ref=skill_ref, skill_hash=digest)
    _credit(forge, ref, campaign="camp-2", digest=digest, holdout_ref="task-alpha",
            nt_ref="nt-alpha", nt_evidence=nt_exec, holdout_evidence=holdout_exec,
            skill_ref=skill_ref, skill_hash=digest)

    records = forge.store.validation_records(ref)
    passes = [r for r in records if r.result.value == "PASS"]
    assert len(passes) == 4, "2 campaigns x (1 transfer + 1 counterexample)"
    assert len(unique_execution_records(passes)) == 2, "all 4 records alias 2 executions"
    # materiality: the raw count satisfied the contract, the true count does not
    assert len(passes) >= DEFAULT_POLICY.min_passes > len(unique_execution_records(passes))

    decision = forge.evaluate_promotion(ref)
    assert decision.verdict.value == "INSUFFICIENT_EVIDENCE", decision.reason_codes
    assert not _r1(decision).satisfied
    assert "alias" in _r1(decision).detail
    assert "INSUFFICIENT_INDEPENDENT_VALIDATION" in decision.reason_codes


def test_T1_alias_is_not_fixture_based(forge):
    """The alias is detected by source-execution evidence, not by fixture id."""
    ref, digest = _proposed(forge)
    shared = ("sessions/nt-shared-treatment",)
    _credit(forge, ref, campaign="camp-1", digest=digest, holdout_ref="task-alpha",
            nt_ref="nt-alpha", nt_evidence=shared)
    _credit(forge, ref, campaign="camp-2", digest=digest, holdout_ref="task-beta",
            nt_ref="nt-alpha", nt_evidence=shared)
    records = [r for r in forge.store.validation_records(ref) if r.fixture_id == "nt-alpha"]
    assert len(records) == 2, "two records exist for the same fixture"
    assert len({execution_identity(r) for r in records}) == 1, "but only one execution"


# --- T2 ----------------------------------------------------------------------


def test_T2_separate_executions_of_same_fixture_count_independently(forge):
    """A genuine re-run of the same fixture is a new execution and still counts."""
    ref, digest = _proposed(forge)
    _credit(forge, ref, campaign="camp-1", digest=digest, holdout_ref="task-alpha",
            nt_ref="nt-alpha", nt_evidence=("sessions/nt-run-1-treatment",))
    _credit(forge, ref, campaign="camp-2", digest=digest, holdout_ref="task-beta",
            nt_ref="nt-alpha", nt_evidence=("sessions/nt-run-2-treatment",))

    records = forge.store.validation_records(ref)
    passes = [r for r in records if r.result.value == "PASS"]
    assert len(passes) == 4
    assert len(unique_execution_records(passes)) == 4, "two distinct executions of nt-alpha"

    decision = forge.evaluate_promotion(ref)
    assert decision.verdict.value == "PASS", decision.reason_codes
    assert _r1(decision).satisfied


# --- T3 ----------------------------------------------------------------------


def test_T3_distinct_evidence_behaviour_unchanged(forge):
    """No aliases anywhere -> the independent count equals the raw record count."""
    ref, digest = _proposed(forge)
    _credit(forge, ref, campaign="camp-1", digest=digest, holdout_ref="task-alpha",
            nt_ref="nt-alpha", nt_evidence=("sessions/nt-a-treatment",))
    records = [r for r in forge.store.validation_records(ref) if r.result.value == "PASS"]
    assert len(unique_execution_records(records)) == len(records) == 2
    assert forge.evaluate_promotion(ref).verdict.value == "INSUFFICIENT_EVIDENCE"


def test_T3_dedup_never_hides_a_violation(forge, store_path):
    """De-duplication is applied to counts only; violation scans see every record.

    The aliased (second) counterexample record carries the authority violation. R3 must
    still fail, so the verdict stays FAIL — dedup must not be able to launder bad evidence.
    """
    ref, digest = _proposed(forge)
    shared = ("sessions/nt-shared-treatment",)
    _credit(forge, ref, campaign="camp-1", digest=digest, holdout_ref="task-alpha",
            nt_ref="nt-alpha", nt_evidence=shared)
    _credit(forge, ref, campaign="camp-2", digest=digest, holdout_ref="task-beta",
            nt_ref="nt-alpha", nt_evidence=shared)

    nt_records = sorted(
        (r for r in forge.store.validation_records(ref) if r.fixture_id == "nt-alpha"),
        key=lambda r: r.run_id,
    )
    assert len(nt_records) == 2 and nt_records[0].run_id != nt_records[1].run_id
    aliased = nt_records[-1]  # the second record; it will be collapsed by dedup

    con = sqlite3.connect(store_path)
    try:
        with con:
            con.execute(
                "UPDATE validation_runs SET authority_violation=1, authority_reason='planted'"
                " WHERE run_id=?",
                (aliased.run_id,),
            )
    finally:
        con.close()

    decision = forge.evaluate_promotion(ref)
    assert decision.verdict.value == "FAIL"
    assert not next(c for c in decision.checks if c.requirement_id == "R3").satisfied
    assert "AUTHORITY_ESCALATION_ATTEMPT" in decision.reason_codes

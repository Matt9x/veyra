"""Historical Campaign S7 verification tests (requires private campaigns/s7 artifacts).

Quarantined outside default CI (`norecursedirs = ["historical"]`) because
historical campaign SQLite ledgers and audit JSONs were excluded from the
public source archive. Core behavioral invariants (deduplication, alias handling,
and violation scanning) are verified in `tests/test_evidence_identity.py`.
"""
from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from veritas_skillforge.contracts import SkillRef
from veritas_skillforge.validation import unique_execution_records

S7_DIR = Path(__file__).resolve().parents[2] / "campaigns" / "s7"
C02_DB = S7_DIR / "s7.skillforge.db"


def _campaign_ledger(tmp_path, drop_assignment: str | None):
    if not C02_DB.is_file():
        pytest.skip("historical campaign ledger not present in open-source snapshot")
    copy = tmp_path / "ledger.db"
    shutil.copy2(C02_DB, copy)
    if drop_assignment:
        con = sqlite3.connect(str(copy))
        try:
            with con:
                con.execute("DELETE FROM validation_runs WHERE assignment_id=?", (drop_assignment,))
                con.execute("DELETE FROM validation_assignments WHERE assignment_id=?", (drop_assignment,))
        finally:
            con.close()
    return copy


def test_T4_campaign01_decision_reproducible(tmp_path):
    from benchmarks.fixture_data import registry
    from veritas_skillforge.api import SkillForge

    db = _campaign_ledger(tmp_path, drop_assignment="asg-s7-eda6b2dda93e3c64")
    forge = SkillForge(str(db), registry=registry())
    try:
        ref = SkillRef("verify-before-finish-minimal-fix", 1)
        decision = forge.evaluate_promotion(ref)
        assert decision.verdict.value == "INSUFFICIENT_EVIDENCE"
    finally:
        forge.store.close()


def test_T5_campaign02_result_bundle_unchanged():
    bundle = S7_DIR / "s7-campaign-02-results.json"
    if not bundle.is_file():
        pytest.skip("historical campaign results not present in open-source snapshot")
    data = json.loads(bundle.read_text(encoding="utf-8"))
    assert data["s7_gate"]["verdict"] == "NOT_LIVE_VALIDATED"

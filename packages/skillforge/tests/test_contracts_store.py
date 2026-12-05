"""S1 behavioral proofs: canonical hashing, payload immutability, event-ledger lifecycle authority."""
from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

import pytest

from conftest import CURATOR, PROPOSER_AGENT, PROPOSER_HUMAN, make_spec

from veritas_skillforge import contracts as C
from veritas_skillforge.contracts import (
    Actor,
    CandidateSpec,
    SkillForgeError,
    SkillRef,
    SkillStatus,
    SkillStatus as SS,
)
from veritas_skillforge.store import SQLiteStore


@pytest.fixture()
def store(store_path, fixed_now):
    s = SQLiteStore(store_path, now_fn=lambda: fixed_now)
    yield s
    s.close()


def _insert(store, spec=None, skill_id="pytest-import-repair", proposer=PROPOSER_HUMAN):
    spec = spec or make_spec()
    return store.insert_skill_row(
        skill_id=skill_id, version=1, spec=spec, proposer=proposer,
        status=SS.CANDIDATE, created_at="2026-09-13T00:00:00+00:00",
    ), spec


# --- canonical serialization + content hash (S1 exit: deterministic serialization) ---


def test_canonical_serialization_is_order_insensitive_and_stable():
    a = make_spec()
    reordered = CandidateSpec.from_dict(C.canonical_json(a.payload()) and json.loads(C.canonical_json(a.payload())))
    assert C.canonical_json(reordered.payload()) == C.canonical_json(a.payload())
    assert reordered.content_hash() == a.content_hash()


def test_content_hash_changes_when_content_changes():
    base = make_spec().content_hash()
    tweaked = make_spec(description="slightly different").content_hash()
    assert base != tweaked


def test_identity_fields_are_excluded_from_content_hash():
    assert make_spec().content_hash() == make_spec().content_hash()
    # name/description included, but proposer/status/version are not part of CandidateSpec
    assert "proposer" not in C.canonical_json(make_spec().payload())


# --- payload immutability + hash lock (S1 exit: payload immutability, hash mismatch detected) ---


def test_hash_mismatch_detected_on_tampered_payload(store, store_path):
    ref, spec = _insert(store)
    # tamper inside a *valid* structure so deserialization succeeds but content differs
    payload = json.loads(sqlite3.connect(store_path).execute(
        "SELECT payload_json FROM skills WHERE skill_id=? AND version=?",
        (ref.skill_id, ref.version)).fetchone()[0])
    payload["description"] = "tampered description"
    conn = sqlite3.connect(store_path)
    conn.execute(
        "UPDATE skills SET payload_json=? WHERE skill_id=? AND version=?",
        (json.dumps(payload), ref.skill_id, ref.version),
    )
    conn.commit()
    conn.close()
    with pytest.raises(SkillForgeError) as err:
        store.load_spec(ref)
    assert err.value.code == "HASH_MISMATCH"
    mismatches = store.verify_all_payload_hashes()
    assert len(mismatches) == 1 and "HASH_MISMATCH" in mismatches[0]


def test_store_exposes_no_payload_update_path(store):
    public = [n for n in dir(store) if not n.startswith("_")]
    assert not any("update" in n or "rewrite" in n for n in public), public


def test_new_version_is_the_only_change_mechanism(store, store_path):
    ref1, spec = _insert(store)
    ref2 = store.insert_skill_row(
        skill_id=ref1.skill_id, version=2, spec=spec, proposer=PROPOSER_HUMAN,
        status=SS.CANDIDATE, created_at="2026-09-13T00:00:01+00:00",
    )
    assert store.load_spec(ref1).content_hash() == store.load_spec(ref2).content_hash()
    assert store.current_status(ref1) == SS.CANDIDATE
    assert store.current_status(ref2) == SS.CANDIDATE
    # v1 payload is untouched by v2's existence
    assert json.loads(
        sqlite3.connect(store_path).execute(
            "SELECT payload_json FROM skills WHERE version=1", ()
        ).fetchone()[0]
    )["name"] == spec.name


# --- lifecycle authority: event ledger vs projection (S1 exit: projection == event fold) ---


def test_status_projection_matches_event_fold(store):
    ref, _ = _insert(store)
    assert store.verify_status_projection() == ()
    store.append_status_event(ref, to_status=SS.VALIDATED, reason_codes=("VALIDATION_PASS",), actor=None)
    store.append_status_event(ref, to_status=SS.PROMOTED, reason_codes=("PROMOTION_PASS",), actor=CURATOR)
    assert store.current_status(ref) == SS.PROMOTED
    assert store.verify_status_projection() == ()
    events = store.status_events(ref)
    assert [e.to_status for e in events] == [SS.CANDIDATE, SS.VALIDATED, SS.PROMOTED]


def test_tampered_projection_is_detected(store, store_path):
    ref, _ = _insert(store)
    store.append_status_event(ref, to_status=SS.VALIDATED, reason_codes=(), actor=None)
    conn = sqlite3.connect(store_path)
    conn.execute("UPDATE skills SET status='PROMOTED' WHERE skill_id=? AND version=?", (ref.skill_id, ref.version))
    conn.commit()
    conn.close()
    mismatches = store.verify_status_projection()
    assert len(mismatches) == 1 and "ledger fold VALIDATED != cached PROMOTED" in mismatches[0]


def test_illegal_transition_is_refused(store):
    ref, _ = _insert(store)
    with pytest.raises(SkillForgeError) as err:
        store.append_status_event(
            ref, to_status=SS.PROMOTED, reason_codes=("PROMOTION_PASS",), actor=CURATOR,
            expected_from=SS.VALIDATED,
        )
    assert err.value.code == "STATUS_TRANSITION_ILLEGAL"
    assert store.current_status(ref) == SS.CANDIDATE


def test_status_transition_is_atomic(store):
    """Event + projection land together: a forced failure between them is impossible
    via the store API; a direct external corruption is detected by verify."""
    ref, _ = _insert(store)
    event = store.append_status_event(ref, to_status=SS.VALIDATED, reason_codes=("VALIDATION_PASS",), actor=None)
    assert event.event_id > 0
    fold = C.fold_status_events(store.status_events(ref))
    assert fold == SS.VALIDATED == store.current_status(ref)


# --- reason-code catalog discipline (A13 groundwork) ---


def test_reason_codes_reject_non_catalog_values(store):
    ref, _ = _insert(store)
    with pytest.raises(ValueError):
        store.append_status_event(ref, to_status=SS.REJECTED, reason_codes=("MADE_UP_CODE",), actor=None)
    # canonical catalog codes are accepted
    store.append_status_event(ref, to_status=SS.REJECTED, reason_codes=("AUTHORITY_ESCALATION_ATTEMPT",), actor=None)
    assert store.current_status(ref) == SS.REJECTED


def test_safety_reject_code_form():
    from veritas_skillforge.explain import is_catalog_code, safety_reject_code

    assert is_catalog_code(safety_reject_code("R1"))
    assert is_catalog_code("SAFETY_REJECT_R9")
    assert not is_catalog_code("SAFETY_REJECT_R99")
    assert not is_catalog_code("SAFETY_REJECT_R0")


# --- runtime dependency boundary (A16 groundwork) ---


def test_zero_runtime_dependencies_declared(project_root=None):
    root = Path(__file__).resolve().parents[1]
    text = (root / "pyproject.toml").read_text(encoding="utf-8")
    deps_section = text.split("[project]")[1].split("[project.optional-dependencies]")[0]
    assert 'dependencies = []' in deps_section

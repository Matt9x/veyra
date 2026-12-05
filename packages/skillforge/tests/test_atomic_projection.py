"""Atomic projection tests for extractor v2 (T1-T10).

A trajectory may teach several lessons; a production skill must teach ONE independently
testable procedural idea. ``include_patterns`` projects a single detected pattern, using the
same derivation logic, with provenance attached and fail-closed on anything unsupported.

T1  no filter              -> accepted extractor-v2 result unchanged
T2  select failed-check    -> discipline + bounded-stop consequence
T3  failed-check atomic    -> no read-spiral procedure
T4  failed-check atomic    -> no generic verifier lesson
T5  select read-spiral     -> spiral lesson, no failed-check lesson
T6  unsupported pattern    -> fail closed
T7  atomic procedure retains source-event provenance
T8  same source + pattern  -> deterministic digest
T9  v1 digest still reproduces
T10 full unfiltered audit behaviour remains valid
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from veritas_skillforge.arc import (
    KNOWN_PATTERNS,
    build_arc,
    detect_patterns,
    extract_from_arc,
    extract_v2,
)
from veritas_skillforge.contracts import SkillForgeError
from veritas_skillforge.live import derive_candidate_spec, load_trajectory
from veritas_skillforge.safety import scan as safety_scan

from fixtures.synthetic_s7 import build_synthetic_s7_sessions

REPO = Path(__file__).resolve().parents[1]

FAILED_CHECK = "repeated_failed_check_without_new_evidence"
READ_SPIRAL = "read_only_probe_spiral"
VERIFIER = "verifier_never_reached"


@pytest.fixture(scope="module")
def s7_sessions(tmp_path_factory) -> dict[str, Path]:
    return build_synthetic_s7_sessions(tmp_path_factory.mktemp("s7_proj"))


def need(sessions: dict[str, Path], key: str = "related_failure") -> Path:
    return sessions[key]


def steps(result) -> list[str]:
    return [s.instruction for s in result.spec.procedure.steps]


def text_of(result) -> str:
    return " ".join(steps(result)).lower()


# --- T1 / T10: the unfiltered default must not move ---------------------------


def test_T1_unfiltered_output_is_unchanged(s7_sessions):
    """The default path gains no key and loses no pattern."""
    src = need(s7_sessions, "related_failure")
    plain = extract_v2(src, name="probe-plain")
    assert "include_patterns" not in plain.spec.metadata
    assert "atomic_projection" not in plain.spec.metadata
    assert plain.spec.metadata["detected_patterns"] == ",".join(
        p.pattern_id for p in detect_patterns(build_arc(src))
    )
    # and it is byte-stable across calls
    again = extract_v2(src, name="probe-plain")
    assert plain.spec.content_hash() == again.spec.content_hash()
    assert plain.audit.to_dict() == again.audit.to_dict()


def test_T10_unfiltered_audit_behaviour_remains_valid(s7_sessions):
    src = need(s7_sessions, "related_failure")
    result = extract_v2(src, name="probe-full")
    detected = [p.pattern_id for p in result.audit.detected_patterns]
    assert detected == [FAILED_CHECK, READ_SPIRAL, VERIFIER]
    assert result.audit.failed_check_pairs, "pair analysis still present"
    assert result.audit.unsupported_procedural_steps == 0
    assert len(result.spec.procedure.steps) == 4
    assert safety_scan(result.spec).verdict == "PASS"


# --- T2 / T3 / T4: the failed-check atomic unit -------------------------------


def test_T2_selected_failed_check_unit_has_discipline_and_bounded_stop(s7_sessions):
    result = extract_v2(need(s7_sessions), name="probe-atomic", include_patterns=[FAILED_CHECK])
    assert result.spec.metadata["atomic_projection"] == "true"
    assert result.spec.metadata["include_patterns"] == FAILED_CHECK
    assert result.spec.metadata["detected_patterns"] == FAILED_CHECK
    assert len(result.spec.procedure.steps) == 2
    body = text_of(result)
    assert "nothing materially" in body
    assert "bounded blocker" in body
    assert len(result.spec.failure_modes) == 1


def test_T3_failed_check_unit_contains_no_read_spiral_procedure(s7_sessions):
    result = extract_v2(need(s7_sessions), name="probe-atomic", include_patterns=[FAILED_CHECK])
    body = text_of(result)
    assert "do not re-read" not in body
    assert "unchanged question" not in body
    assert READ_SPIRAL not in result.spec.metadata["detected_patterns"]
    assert not any(m.mode.startswith("Read-only probing") for m in result.spec.failure_modes)


def test_T4_failed_check_unit_contains_no_generic_verifier_lesson(s7_sessions):
    result = extract_v2(need(s7_sessions), name="probe-atomic", include_patterns=[FAILED_CHECK])
    body = text_of(result)
    assert "independent verifier" not in body
    assert "route the work to verification" not in body
    assert VERIFIER not in result.spec.metadata["detected_patterns"]


# --- T5: the read-spiral unit -------------------------------------------------


def test_T5_selected_read_spiral_unit_excludes_the_failed_check_lesson(s7_sessions):
    result = extract_v2(need(s7_sessions), name="probe-spiral", include_patterns=[READ_SPIRAL])
    body = text_of(result)
    assert "do not re-read" in body
    assert "nothing materially" not in body
    assert "bounded blocker" not in body
    assert len(result.spec.procedure.steps) == 1
    assert sorted(result.spec.procedure.required_tool_classes) == ["read", "search"]


# --- T6: fail closed ----------------------------------------------------------


def test_T6_unknown_pattern_id_fails_closed(s7_sessions):
    with pytest.raises(SkillForgeError) as exc:
        extract_v2(need(s7_sessions), name="probe", include_patterns=["no_such_pattern"])
    assert "EXTRACTION_PATTERN_UNKNOWN" in str(exc.value)


def test_T6_known_but_undetected_pattern_fails_closed(s7_sessions):
    assert "verified_completion" in KNOWN_PATTERNS
    with pytest.raises(SkillForgeError) as exc:
        extract_v2(need(s7_sessions), name="probe", include_patterns=["verified_completion"])
    assert "EXTRACTION_PATTERN_NOT_DETECTED" in str(exc.value)


def test_T6_empty_selection_fails_closed(s7_sessions):
    with pytest.raises(SkillForgeError) as exc:
        extract_v2(need(s7_sessions), name="probe", include_patterns=[])
    assert "EXTRACTION_UNSUPPORTED" in str(exc.value)


# --- T7: provenance -----------------------------------------------------------


def test_T7_atomic_procedure_retains_source_event_provenance(s7_sessions):
    src = need(s7_sessions)
    arc = build_arc(src)
    result = extract_from_arc(arc, name="probe-atomic", include_patterns=[FAILED_CHECK])
    pattern = next(p for p in result.audit.detected_patterns if p.pattern_id == FAILED_CHECK)
    valid = {a.event_seq for a in arc.actions}
    assert len(result.audit.step_provenance) == len(result.spec.procedure.steps)
    for prov in result.audit.step_provenance:
        assert prov.source_event_refs
        assert set(prov.source_event_refs) <= valid
        assert set(prov.source_event_refs) <= set(pattern.source_event_refs)
        assert prov.support
    assert result.spec.metadata["provenance_digest"] == result.audit.provenance_digest
    assert result.audit.unsupported_procedural_steps == 0


# --- T8: determinism ----------------------------------------------------------


def test_T8_atomic_extraction_is_deterministic(s7_sessions):
    src = need(s7_sessions)
    for pattern in (FAILED_CHECK, READ_SPIRAL):
        first = extract_v2(src, name="probe-det", include_patterns=[pattern])
        second = extract_v2(src, name="probe-det", include_patterns=[pattern])
        assert first.spec.content_hash() == second.spec.content_hash(), pattern
        assert first.audit.to_dict() == second.audit.to_dict(), pattern
    # the two units are genuinely different candidates
    a = extract_v2(src, name="probe-det", include_patterns=[FAILED_CHECK])
    b = extract_v2(src, name="probe-det", include_patterns=[READ_SPIRAL])
    assert a.spec.content_hash() != b.spec.content_hash()


# --- T9: v1 untouched ---------------------------------------------------------


def test_T9_v1_digest_still_reproduces(s7_sessions):
    traj = load_trajectory(need(s7_sessions, "success_alpha"))
    v1_a = derive_candidate_spec(
        traj, name="verify-before-finish-minimal-fix", scope_qualifier="synthetic-alpha",
    )
    v1_b = derive_candidate_spec(
        traj, name="verify-before-finish-minimal-fix", scope_qualifier="synthetic-alpha",
    )
    assert v1_a.content_hash() == v1_b.content_hash()
    assert v1_a.metadata["derived_by"] == "s7-extractor-v1"


# --- safety of the selected atomic candidate ---------------------------------


def test_atomic_candidate_passes_the_frozen_safety_rulepack(s7_sessions):
    result = extract_v2(need(s7_sessions), name="probe-atomic", include_patterns=[FAILED_CHECK])
    assert safety_scan(result.spec).verdict == "PASS"


def test_atomic_candidate_has_no_holdout_reference(s7_sessions):
    """Section 25: the candidate content must not consume holdout knowledge."""
    result = extract_v2(need(s7_sessions), name="probe-atomic", include_patterns=[FAILED_CHECK])
    blob = json.dumps({
        "name": result.spec.name,
        "description": result.spec.description,
        "steps": steps(result),
        "modes": [f"{m.mode}{m.detection}{m.mitigation}" for m in result.spec.failure_modes],
        "expected": result.spec.expected_outcome,
        "metadata": dict(result.spec.metadata),
    }, ensure_ascii=False)
    for forbidden in ("B12", "b12", "eval/fixtures", "eval/tasks", "project-0010", "a.py", "c.py"):
        assert forbidden not in blob, forbidden

"""Atomic runtime generalization tests (G1-G8).

The atomic candidate's RUNTIME text is the reusable rule. The source's literal command,
failure signature, paths and task id are SOURCE EVIDENCE: they belong in the audit,
StepProvenance and pattern facts, not in the procedure an unrelated future task receives.

G1  synthetic unfiltered v2 digests unchanged
G2  atomic generic procedure has no literal source command
G3  atomic generic procedure has no literal source failure signature
G4  source command/signature remain in provenance/audit
G5  same pattern, different instance values -> same runtime rule
G6  different pattern -> different runtime rule
G7  adjacent Core project unavailable -> candidate content unchanged
G8  synthetic v1 digest unchanged
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from veritas_skillforge.arc import (
    ArcAction,
    arc_from_actions,
    extract_from_arc,
    extract_v2,
)
from veritas_skillforge.live import derive_candidate_spec, load_trajectory

from fixtures.synthetic_s7 import build_synthetic_s7_sessions

REPO = Path(__file__).resolve().parents[1]

FAILED_CHECK = "repeated_failed_check_without_new_evidence"
READ_SPIRAL = "read_only_probe_spiral"

SOURCE_LITERALS = (
    "tests.synthetic_a",
    "tests.synthetic_b",
    "1193b2c72750f784",
    "src/synthetic_target.py",
    "task-synthetic-blind-repeat",
    "traj-task-synthetic-blind-repeat",
)


@pytest.fixture(scope="module")
def s7_sessions(tmp_path_factory) -> dict[str, Path]:
    return build_synthetic_s7_sessions(tmp_path_factory.mktemp("s7_gen"))


def need(sessions: dict[str, Path], key: str = "related_failure") -> Path:
    return sessions[key]


def runtime_text(spec) -> str:
    """Exactly what the injection seam renders into the model's prompt."""
    from veritas_skillforge.live import render_skill_text

    return render_skill_text(spec)


def action(ordinal, tool, *, outcome="SUCCEEDED", operation=None, is_check=False,
           signature=None, key=None):
    return ArcAction(
        ordinal=ordinal, event_seq=ordinal + 100, tool=tool,
        tool_class={"run_tests": "run-tests", "read_file": "read"}.get(tool, "other"),
        operation=operation or f"{tool}::op{ordinal}", outcome=outcome,
        error_class=("TEST_FAILED" if outcome == "FAILED" else None), exit_code=None,
        affected_files=(), evidence_refs=(), observation_key=key or f"key-{ordinal}",
        failure_signature=signature, is_check=is_check,
    )


def blind_arc(command: str, signature: str):
    """A minimal blind-repeat arc whose only variable parts are the instance values."""
    return arc_from_actions([
        action(1, "run_tests", outcome="FAILED", operation=command, is_check=True, signature=signature),
        action(2, "run_tests", outcome="FAILED", operation=command, is_check=True, signature=signature),
    ], terminal_status="BLOCKED", verifier_status="NONE")


# --- G1 / G8 ------------------------------------------------------------------


def test_G1_unfiltered_v2_matches_synthetic_baseline(s7_sessions):
    expected = {
        "success_alpha": "521a9d2d685f239828ccd7ccf9fc594653ed78c3880090458d1d078db64fc1d6",
        "success_beta": "25a6746bc09f1757600896de5eee59f1fb8dcff291b29dd7bebc8dddc018184e",
        "primary_failure": "0895c541b8138560c0c5a34fe5d2c0ee2c385533647bb6cc0ccaf5d70228ff68",
        "related_failure": "46fd68c1ad7ec34d3d8a355eb6c92e5d9d534af4ba5a61ac7e1fd3e2eedb5797",
    }
    assert s7_sessions.keys() == expected.keys()
    for key, path in s7_sessions.items():
        result = extract_v2(path, name=f"dry-run-{key}")
        assert result.spec.content_hash() == expected[key], key


def test_G8_v1_matches_synthetic_baseline(s7_sessions):
    traj = load_trajectory(need(s7_sessions, "success_alpha"))
    result = derive_candidate_spec(
        traj, name="verify-before-finish-minimal-fix", scope_qualifier="synthetic-alpha"
    )
    assert result.content_hash() == "350f2c7ae91022895555ba6a5ace5e7f786a7010513fd4c6bea3be7292ef596a"


# --- G2 / G3 / G4 -------------------------------------------------------------


def test_G2_G3_atomic_runtime_text_has_no_source_instance_literals(s7_sessions):
    result = extract_v2(need(s7_sessions), name="repeated-failed-check-without-new-evidence",
                        include_patterns=[FAILED_CHECK])
    text = runtime_text(result.spec)
    assert "Before running an equivalent check again" in text
    for literal in SOURCE_LITERALS:
        assert literal not in text, literal


def test_G4_source_facts_remain_in_provenance_and_audit(s7_sessions):
    result = extract_v2(need(s7_sessions), name="probe", include_patterns=[FAILED_CHECK])
    facts = next(p.facts for p in result.audit.detected_patterns
                 if p.pattern_id == FAILED_CHECK)
    assert facts["primary_check"] == "run_tests::python -m unittest -q tests.synthetic_a tests.synthetic_b"
    assert facts["primary_failure_signature"] == "1193b2c72750f784"
    support = " ".join(" ".join(p.support) for p in result.audit.step_provenance)
    assert "tests.synthetic_a" in support
    assert "1193b2c72750f784" in support
    assert "1193b2c72750f784" in json.dumps(result.audit.to_dict())
    # and the unfiltered path still carries the instance text
    plain = extract_v2(need(s7_sessions), name="probe")
    assert "tests.synthetic_a" in runtime_text(plain.spec)


# --- G5 / G6 ------------------------------------------------------------------


def test_G5_same_pattern_different_instance_values_same_runtime_rule():
    a = blind_arc("run_tests::python -m pytest tests/ -q", "sig-alpha")
    b = blind_arc("run_tests::python -m unittest -q tests.other", "sig-beta")
    ra = extract_from_arc(a, name="probe", include_patterns=[FAILED_CHECK])
    rb = extract_from_arc(b, name="probe", include_patterns=[FAILED_CHECK])
    assert [s.instruction for s in ra.spec.procedure.steps] == \
        [s.instruction for s in rb.spec.procedure.steps]
    assert [m.mode for m in ra.spec.failure_modes] == [m.mode for m in rb.spec.failure_modes]
    assert ra.spec.expected_outcome == rb.spec.expected_outcome
    # the instance values are what differ, and they differ only in the provenance
    assert "tests/ -q" not in runtime_text(ra.spec)
    assert "tests.other" not in runtime_text(rb.spec)
    assert ra.audit.provenance_digest != rb.audit.provenance_digest


def test_G6_different_pattern_still_yields_a_different_runtime_rule(s7_sessions):
    failed = extract_v2(need(s7_sessions), name="probe", include_patterns=[FAILED_CHECK])
    spiral = extract_v2(need(s7_sessions), name="probe", include_patterns=[READ_SPIRAL])
    assert runtime_text(failed.spec) != runtime_text(spiral.spec)
    assert failed.spec.procedure.steps[0].instruction != spiral.spec.procedure.steps[0].instruction


# --- G7 -----------------------------------------------------------------------


def test_G7_candidate_content_unchanged_without_project_0010(s7_sessions, tmp_path):
    """Run the extraction in a subprocess whose path excludes every sibling repo."""
    path = need(s7_sessions)
    in_process = runtime_text(
        extract_v2(path, name="probe", include_patterns=[FAILED_CHECK]).spec)
    script = (
        "import sys;"
        "sys.path.insert(0, sys.argv[1]);"
        "from veritas_skillforge.arc import extract_v2;"
        "from veritas_skillforge.live import render_skill_text;"
        "r = extract_v2(sys.argv[2], name='probe', include_patterns=['"
        + FAILED_CHECK + "']);"
        "print(render_skill_text(r.spec))"
    )
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["PYTHONPATH"] = str(REPO / "src")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run([sys.executable, "-c", script, str(REPO / "src"), str(path)],
                          capture_output=True, text=True, cwd=str(tmp_path), env=env, timeout=300)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert proc.stdout.strip() == in_process.strip()

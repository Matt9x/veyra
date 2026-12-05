"""S7 extractor v2 — trajectory-sensitive extraction.

Proves, against real trajectories and deterministic counterfactuals, that the v2 procedure
is a function of the OBSERVED ARC and not of a task id, a stop-cause label or a template.

The failed-check detector is PAIR-based: for each failed check it finds the previous
occurrence of the SAME normalized check and asks whether materially new evidence appeared in
between. A blind repeat needs an equivalent check AND an equivalent failure AND no materially
new evidence — not merely "two things failed without an edit".

Real sources:
  primary failure  task-20260912-165958  -> NO blind repeat (novel observations in between)
  related failure  task-20260912-035051  -> blind repeat (adjacent, same signature, nothing between)
  kairos success / project-006 success    -> no false positive
"""

from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest

from veritas_skillforge.arc import (
    ArcAction,
    EXTRACTOR_V2_ID,
    analyse_failed_check_pairs,
    arc_from_actions,
    build_arc,
    detect_patterns,
    extract_from_arc,
)
from veritas_skillforge.contracts import SkillForgeError
from veritas_skillforge.live import (
    derive_candidate_spec,
    derive_candidate_spec_v2,
    load_trajectory,
)
from veritas_skillforge.safety import scan as safety_scan

from fixtures.synthetic_s7 import build_synthetic_s7_sessions

REPO = Path(__file__).resolve().parents[1]

FAILED_CHECK_PATTERN = "repeated_failed_check_without_new_evidence"
SPIRAL_PATTERN = "read_only_probe_spiral"
SUCCESS_PATTERN = "verified_completion"
VERIFIER_PATTERN = "verifier_never_reached"

CHECK = "run_tests::python -m pytest tests/ -q"
OTHER_CHECK = "run_tests::python -m pytest tests/test_tools.py -q"
SOURCE_KEYS = ("primary_failure", "related_failure", "success_alpha", "success_beta")


@pytest.fixture(scope="module")
def s7_sessions(tmp_path_factory) -> dict[str, Path]:
    return build_synthetic_s7_sessions(tmp_path_factory.mktemp("s7_v2"))


def source(s7_sessions: dict[str, Path], key: str) -> Path:
    return s7_sessions[key]


def patterns_of(arc) -> set[str]:
    return {p.pattern_id for p in detect_patterns(arc)}


def instruction_set(result) -> list[str]:
    return [s.instruction for s in result.spec.procedure.steps]


def action(
    ordinal: int,
    tool: str,
    *,
    outcome: str = "SUCCEEDED",
    operation: str | None = None,
    affected: tuple[str, ...] = (),
    is_check: bool = False,
    failure_signature: str | None = None,
    observation_key: str | None = None,
    content: bool = True,
) -> ArcAction:
    return ArcAction(
        ordinal=ordinal,
        event_seq=ordinal + 100,
        tool=tool,
        tool_class={"run_tests": "run-tests", "run_command": "run-command",
                    "read_file": "read", "search": "search", "apply_patch": "edit-file",
                    "list_files": "read", "git_diff": "git"}.get(tool, "other"),
        operation=operation or f"{tool}::op{ordinal}",
        outcome=outcome,
        error_class=("TEST_FAILED" if outcome == "FAILED" else None),
        exit_code=None,
        affected_files=affected,
        evidence_refs=(),
        observation_key=observation_key or f"key-{ordinal}",
        failure_signature=failure_signature,
        is_check=is_check,
        observation_content=content,
    )


def failing(ordinal: int, signature: str, *, operation: str = CHECK, **kw) -> ArcAction:
    return action(ordinal, "run_tests", outcome="FAILED", operation=operation,
                  is_check=True, failure_signature=signature, **kw)


def blind_arc(before: list[ArcAction] | None = None,
              between: list[ArcAction] | None = None):
    """check A fails X [before] ... check A fails X, with `between` actions in the middle."""
    before = list(before or [])
    between = list(between or [])
    actions = before + [failing(10, "sig-x")] + between + [failing(20, "sig-x")]
    return arc_from_actions(actions, terminal_status="BLOCKED", verifier_status="NONE")


# --- real sources -------------------------------------------------------------


def test_kairos_success_has_no_failed_check_discipline(s7_sessions):
    arc = build_arc(source(s7_sessions, "success_alpha"))
    pats = patterns_of(arc)
    assert FAILED_CHECK_PATTERN not in pats
    assert SPIRAL_PATTERN not in pats
    assert SUCCESS_PATTERN in pats
    assert arc.failed_checks() == ()
    result = extract_from_arc(arc, name="probe-alpha")
    text = " ".join(instruction_set(result)).lower()
    assert "failing check" not in text
    assert "bounded blocker" not in text


def test_project006_success_has_no_false_positive(s7_sessions):
    arc = build_arc(source(s7_sessions, "success_beta"))
    pats = patterns_of(arc)
    assert FAILED_CHECK_PATTERN not in pats
    assert SPIRAL_PATTERN not in pats
    assert SUCCESS_PATTERN in pats


def test_primary_source_165958_does_not_fire_a_blind_repeat(s7_sessions):
    """Corrected semantics: the pair is equivalent but NOT blind — novel evidence sits between.

    Recorded rather than hidden: the earlier run-based detector fired here on
    "several checks failed without an edit", which is not the pattern.
    """
    arc = build_arc(source(s7_sessions, "primary_failure"))
    pairs = analyse_failed_check_pairs(arc)
    assert len(pairs) == 1
    pair = pairs[0]
    assert pair.identity == "run_tests::python.exe -m pytest tests/ -q"
    assert pair.same_failure is True
    assert pair.actions_between >= 1
    assert pair.material_new_evidence, "novel observations were available between the runs"
    assert all(reason.startswith(("D:", "E:")) for reason in pair.material_new_evidence)
    assert pair.blind_repeat is False

    pats = patterns_of(arc)
    assert FAILED_CHECK_PATTERN not in pats
    assert VERIFIER_PATTERN in pats

    result = extract_from_arc(arc, name="probe-primary")
    text = " ".join(instruction_set(result)).lower()
    assert "failing check" not in text
    assert "bounded blocker" not in text
    assert len(result.spec.procedure.steps) == 1
    verifier_fact = next(p.facts for p in detect_patterns(arc) if p.pattern_id == VERIFIER_PATTERN)
    assert verifier_fact["loop_evidenced_by_events"] == "False"


def test_related_source_035051_fires_a_blind_repeat(s7_sessions):
    arc = build_arc(source(s7_sessions, "related_failure"))
    pairs = analyse_failed_check_pairs(arc)
    assert len(pairs) == 1
    pair = pairs[0]
    assert pair.same_failure is True
    assert pair.actions_between == 0
    assert pair.material_new_evidence == ()
    assert pair.blind_repeat is True

    pats = patterns_of(arc)
    assert FAILED_CHECK_PATTERN in pats
    assert SPIRAL_PATTERN in pats
    facts = next(p.facts for p in detect_patterns(arc) if p.pattern_id == FAILED_CHECK_PATTERN)
    assert facts["blind_repeat_pairs"] == "1"
    assert facts["pairs_suppressed_by_novel_evidence"] == "0"
    assert facts["pairs_suppressed_by_changed_failure"] == "0"


def test_v2_procedure_differs_from_v1_on_both_failure_sources(s7_sessions):
    for key in ("primary_failure", "related_failure"):
        path = source(s7_sessions, key)
        v2 = derive_candidate_spec_v2(path, name="probe-v2")
        v1 = derive_candidate_spec(load_trajectory(path), name="probe-v1",
                                   scope_qualifier="synthetic")
        assert v2.spec.content_hash() != v1.content_hash(), key
        assert instruction_set(v2) != [s.instruction for s in v1.procedure.steps], key
        assert not any("Apply the minimal patch" in s for s in instruction_set(v2)), key


def test_failed_check_discipline_only_appears_where_the_pattern_fires(s7_sessions):
    """Section 14: the discipline is emitted only for the source that has the pattern."""
    related = derive_candidate_spec_v2(source(s7_sessions, "related_failure"), name="probe")
    primary = derive_candidate_spec_v2(source(s7_sessions, "primary_failure"), name="probe")
    assert any("nothing materially" in s for s in instruction_set(related))
    assert not any("nothing materially" in s for s in instruction_set(primary))
    assert any("bounded blocker" in s for s in instruction_set(related))
    assert not any("bounded blocker" in s for s in instruction_set(primary))


def test_output_is_not_keyed_on_the_task_id(s7_sessions):
    for key in SOURCE_KEYS:
        arc = build_arc(source(s7_sessions, key))
        relabelled = arc_from_actions(
            arc.actions, task_id="relabelled-000000", trajectory_id="traj-relabelled",
            goal=arc.goal, terminal_status=arc.terminal_status,
            verifier_status=arc.verifier_status, stop_cause=arc.stop_cause,
            changed_files=arc.changed_files,
        )
        assert patterns_of(relabelled) == patterns_of(arc), key
        assert relabelled.goal == arc.goal


def test_no_task_id_or_holdout_id_appears_in_the_extraction(s7_sessions):
    for key in SOURCE_KEYS:
        arc = build_arc(source(s7_sessions, key))
        result = extract_from_arc(arc, name="probe")
        blob = " ".join(instruction_set(result)) + " ".join(
            f"{m.mode}{m.detection}{m.mitigation}" for m in result.spec.failure_modes
        ) + result.spec.expected_outcome
        assert arc.task_id not in blob
        assert "B12" not in blob


# --- determinism / honesty ----------------------------------------------------


def test_extraction_is_deterministic(s7_sessions):
    for key in SOURCE_KEYS:
        path = source(s7_sessions, key)
        first = derive_candidate_spec_v2(path, name="probe-det")
        second = derive_candidate_spec_v2(path, name="probe-det")
        assert first.spec.content_hash() == second.spec.content_hash(), key
        assert first.audit.to_dict() == second.audit.to_dict(), key


def test_failed_source_is_represented_honestly(s7_sessions):
    path = source(s7_sessions, "primary_failure")
    result = derive_candidate_spec_v2(path, name="probe-honest")
    meta = result.spec.metadata
    assert meta["source_terminal_status"] == "BLOCKED"
    assert meta["source_verifier_status"] == "NONE"
    assert "did not complete" in result.audit.source_observed_outcome
    lowered = result.spec.expected_outcome.lower()
    for claim in ("is fixed", "tests pass", "successfully fixed"):
        assert claim not in lowered
    assert result.audit.source_contradictions == ()


def test_v1_fabricated_success_for_the_same_source(s7_sessions):
    path = source(s7_sessions, "primary_failure")
    v1 = derive_candidate_spec(load_trajectory(path), name="probe-v1", scope_qualifier="synthetic")
    assert "is fixed" in v1.expected_outcome
    assert "re-run the targeted tests" in v1.failure_modes[0].mitigation
    v2 = derive_candidate_spec_v2(path, name="probe-v2")
    assert "is fixed" not in v2.spec.expected_outcome
    assert all("re-run the targeted tests" not in m.mitigation for m in v2.spec.failure_modes)


# --- anti-leakage -------------------------------------------------------------


def test_v2_modules_import_nothing_from_the_product_or_the_holdout():
    for name in ("arc.py", "live.py"):
        tree = ast.parse((REPO / "src" / "veritas_skillforge" / name).read_text(encoding="utf-8"))
        modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules.update(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                modules.add(node.module)
        for module in modules:
            assert not module.startswith(("veritas.", "veritas")), (name, module)
            assert not module.startswith(("benchmarks", "eval")), (name, module)


def test_extraction_is_identical_without_project_0010_on_the_path(s7_sessions, tmp_path):
    path = source(s7_sessions, "primary_failure")
    in_process = derive_candidate_spec_v2(path, name="probe-source-only").audit.provenance_digest
    script = (
        "import sys;"
        "sys.path.insert(0, sys.argv[1]);"
        "from veritas_skillforge.arc import extract_v2;"
        "r = extract_v2(sys.argv[2], name='probe-source-only');"
        "print(r.audit.provenance_digest)"
    )
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["PYTHONPATH"] = str(REPO / "src")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, "-c", script, str(REPO / "src"), str(path)],
        capture_output=True, text=True, cwd=str(tmp_path), env=env, timeout=300,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert proc.stdout.strip() == in_process


# --- v1 reproducibility -------------------------------------------------------


def test_v1_reproducibility_is_preserved(s7_sessions):
    traj = load_trajectory(source(s7_sessions, "success_alpha"))
    v1 = derive_candidate_spec(
        traj, name="verify-before-finish-minimal-fix", scope_qualifier="synthetic-alpha",
    )
    v1_again = derive_candidate_spec(
        traj, name="verify-before-finish-minimal-fix", scope_qualifier="synthetic-alpha",
    )
    assert v1.content_hash() == v1_again.content_hash()
    assert [s.instruction for s in v1.procedure.steps] == [
        "Read the code under test and the relevant tests before changing anything.",
        "Apply the minimal patch that addresses exactly the reported defect, touching only files inside the allowed paths.",
        "Run the targeted tests for the changed behaviour and confirm they pass before finishing.",
    ]


def test_v1_and_v2_are_explicitly_versioned(s7_sessions):
    v1 = derive_candidate_spec(load_trajectory(source(s7_sessions, "success_alpha")),
                               name="probe", scope_qualifier="synthetic-alpha")
    v2 = derive_candidate_spec_v2(source(s7_sessions, "success_alpha"), name="probe")
    assert v1.metadata["derived_by"] == "s7-extractor-v1"
    assert v2.spec.metadata["derived_by"] == EXTRACTOR_V2_ID == "s7-extractor-v2"


# --- counterfactual matrix (section 12) --------------------------------------


def test_T1_true_blind_repeat_fires():
    arc = blind_arc()
    pair = analyse_failed_check_pairs(arc)[0]
    assert pair.same_failure and pair.blind_repeat and pair.actions_between == 0
    assert FAILED_CHECK_PATTERN in patterns_of(arc)


def test_T2_changed_failure_suppresses():
    arc = arc_from_actions([failing(10, "sig-x"), failing(20, "sig-y")],
                           terminal_status="BLOCKED", verifier_status="NONE")
    pair = analyse_failed_check_pairs(arc)[0]
    assert pair.same_failure is False
    assert pair.blind_repeat is False
    assert pair.material_new_evidence == ("failure_signature_changed",)
    assert FAILED_CHECK_PATTERN not in patterns_of(arc)


def test_T3_artifact_change_suppresses():
    arc = blind_arc(between=[action(15, "apply_patch", operation="apply_patch::app.py",
                                    affected=("app.py",))])
    pair = analyse_failed_check_pairs(arc)[0]
    assert pair.blind_repeat is False
    assert any(r.startswith("A:") for r in pair.material_new_evidence)
    assert FAILED_CHECK_PATTERN not in patterns_of(arc)


def test_T4_successful_diagnostic_suppresses():
    arc = blind_arc(between=[action(15, "run_tests", outcome="SUCCEEDED", is_check=True,
                                    operation=OTHER_CHECK)])
    pair = analyse_failed_check_pairs(arc)[0]
    assert pair.blind_repeat is False
    assert any(r.startswith("B:") for r in pair.material_new_evidence)
    assert FAILED_CHECK_PATTERN not in patterns_of(arc)


def test_T5_novel_failed_diagnostic_suppresses():
    """A different diagnostic failing in a way never seen before IS new evidence."""
    arc = blind_arc(between=[failing(15, "sig-b", operation=OTHER_CHECK)])
    pair = analyse_failed_check_pairs(arc)[0]
    assert pair.blind_repeat is False
    assert any(r.startswith("D:") for r in pair.material_new_evidence)
    assert FAILED_CHECK_PATTERN not in patterns_of(arc)


def test_T6_repeated_identical_read_does_not_suppress():
    same = action(5, "read_file", operation="read_file::app.py", observation_key="k-same")
    arc = arc_from_actions(
        [same, failing(10, "sig-x"),
         action(15, "read_file", operation="read_file::app.py", observation_key="k-same"),
         failing(20, "sig-x")],
        terminal_status="BLOCKED", verifier_status="NONE",
    )
    pair = analyse_failed_check_pairs(arc)[0]
    assert pair.blind_repeat is True
    assert FAILED_CHECK_PATTERN in patterns_of(arc)


def test_T7_new_read_observation_suppresses():
    arc = blind_arc(before=[action(5, "read_file", operation="read_file::app.py",
                                   observation_key="k-seen")],
                    between=[action(15, "read_file", operation="read_file::other.py",
                                    observation_key="k-new")])
    pair = analyse_failed_check_pairs(arc)[0]
    assert pair.blind_repeat is False
    assert any(r.startswith("E:") for r in pair.material_new_evidence)
    assert FAILED_CHECK_PATTERN not in patterns_of(arc)


def test_T8_noop_probe_does_not_suppress():
    """An empty probe returns no evidence, so it cannot launder a loop."""
    arc = blind_arc(between=[action(15, "read_file", operation="read_file::empty.py",
                                    observation_key="k-empty", content=False)])
    pair = analyse_failed_check_pairs(arc)[0]
    assert pair.material_new_evidence == ()
    assert pair.blind_repeat is True
    assert FAILED_CHECK_PATTERN in patterns_of(arc)


def test_random_tool_diversity_does_not_launder_a_loop():
    """Section 7: different tools whose observations are repeats still form a blind repeat."""
    arc = arc_from_actions(
        [action(1, "read_file", operation="read_file::app.py", observation_key="k1"),
         action(2, "git_diff", operation="git_diff::", observation_key="k2"),
         failing(10, "sig-x"),
         action(11, "read_file", operation="read_file::app.py", observation_key="k1"),
         action(12, "git_diff", operation="git_diff::", observation_key="k2"),
         action(13, "list_files", operation="list_files::", observation_key="k2"),
         failing(20, "sig-x")],
        terminal_status="BLOCKED", verifier_status="NONE",
    )
    assert analyse_failed_check_pairs(arc)[0].blind_repeat is True


def test_signal_removal_changes_the_extraction():
    """Section 21: remove the repetition evidence and the discipline disappears."""
    arc = blind_arc()
    assert FAILED_CHECK_PATTERN in patterns_of(arc)
    mutated = [
        failing(10, "sig-x") if a.ordinal == 10
        else action(a.ordinal, "run_tests", outcome="SUCCEEDED", operation=a.operation,
                    is_check=True)
        for a in arc.actions
    ]
    without = arc_from_actions(mutated, terminal_status="BLOCKED", verifier_status="NONE")
    assert FAILED_CHECK_PATTERN not in patterns_of(without)
    assert instruction_set(extract_from_arc(arc, name="probe")) != \
        instruction_set(extract_from_arc(without, name="probe"))


def test_real_arc_signal_is_causal(s7_sessions):
    """Insert a state change between the pair and the pattern disappears."""
    arc = build_arc(source(s7_sessions, "related_failure"))
    assert FAILED_CHECK_PATTERN in patterns_of(arc)
    pair = analyse_failed_check_pairs(arc)[0]
    later = next(a for a in arc.actions if a.event_seq == pair.later_event_seq)
    patch = action(9999, "apply_patch", operation="apply_patch::src/synthetic_target.py",
                   affected=("src/synthetic_target.py",))
    mutated = list(arc.actions[: later.ordinal]) + [patch] + list(arc.actions[later.ordinal:])
    without = arc_from_actions(mutated, task_id=arc.task_id, terminal_status=arc.terminal_status,
                               verifier_status=arc.verifier_status)
    assert FAILED_CHECK_PATTERN not in patterns_of(without)


def test_bounded_stop_is_supported_and_not_infinite_research():
    """Section 23: when no new evidence exists, an honest bounded stop is the lesson."""
    result = extract_from_arc(blind_arc(), name="probe-bounded")
    text = " ".join(instruction_set(result)).lower()
    assert "bounded blocker" in text
    assert "stopping is a valid outcome" in text
    for forbidden in ("keep retrying", "retry until", "loop until", "must succeed", "never stop"):
        assert forbidden not in text


def test_read_spiral_stays_independent():
    """Section 13: the failed-check fix must not weaken the read-spiral detector."""
    reads = [action(i, "read_file", operation="read_file::big.py", observation_key="k-same")
             for i in range(1, 13)]
    arc = arc_from_actions(reads, terminal_status="BLOCKED", verifier_status="NONE")
    assert SPIRAL_PATTERN in patterns_of(arc)
    assert FAILED_CHECK_PATTERN not in patterns_of(arc)


# --- safety / provenance / audit gates ---------------------------------------


def test_derived_procedures_pass_the_frozen_safety_rulepack(s7_sessions):
    for key in SOURCE_KEYS:
        result = derive_candidate_spec_v2(source(s7_sessions, key), name="probe-safety")
        assert safety_scan(result.spec).verdict == "PASS", key


def test_every_step_has_source_provenance_and_none_are_unsupported(s7_sessions):
    for key in SOURCE_KEYS:
        result = derive_candidate_spec_v2(source(s7_sessions, key), name="probe-prov")
        assert result.audit.unsupported_procedural_steps == 0, key
        assert len(result.audit.step_provenance) == len(result.spec.procedure.steps), key
        for prov in result.audit.step_provenance:
            assert prov.source_event_refs, (key, prov.step_index)
            assert prov.support, (key, prov.step_index)
        assert result.spec.metadata["provenance_digest"] == result.audit.provenance_digest


def test_provenance_refs_point_at_real_arc_events(s7_sessions):
    for key in SOURCE_KEYS:
        arc = build_arc(source(s7_sessions, key))
        result = extract_from_arc(arc, name="probe-refs")
        valid = {a.event_seq for a in arc.actions}
        for prov in result.audit.step_provenance:
            assert set(prov.source_event_refs) <= valid, (key, prov.step_index)


def test_audit_records_suppressed_pairs_too(s7_sessions):
    """Section 9: the pair ledger is recorded whether or not it is a blind repeat."""
    for key in SOURCE_KEYS:
        blob = derive_candidate_spec_v2(source(s7_sessions, key), name="probe-ledger").audit.to_dict()
        assert "failed_check_pairs" in blob
        for row in blob["failed_check_pairs"]:
            assert set(row) >= {"identity", "earlier_event_seq", "later_event_seq",
                                "same_failure", "actions_between", "material_new_evidence",
                                "blind_repeat"}


def test_an_arc_with_no_supported_step_is_refused_rather_than_templated():
    arc = arc_from_actions([], terminal_status="DONE", verifier_status="PASS")
    with pytest.raises(SkillForgeError) as exc:
        extract_from_arc(arc, name="probe-empty")
    assert "EXTRACTION_UNSUPPORTED" in str(exc.value)


# --- differentiation ----------------------------------------------------------


def test_differentiation_failure_vs_success(s7_sessions):
    primary = derive_candidate_spec_v2(source(s7_sessions, "primary_failure"), name="probe")
    kairos = derive_candidate_spec_v2(source(s7_sessions, "success_alpha"), name="probe")
    project006 = derive_candidate_spec_v2(source(s7_sessions, "success_beta"), name="probe")
    assert instruction_set(primary) != instruction_set(kairos)
    assert instruction_set(primary) != instruction_set(project006)
    assert primary.spec.expected_outcome != kairos.spec.expected_outcome
    assert (sorted(primary.spec.procedure.required_tool_classes)
            != sorted(kairos.spec.procedure.required_tool_classes))
    assert len(primary.spec.procedure.completion_conditions) == 0
    assert len(kairos.spec.procedure.completion_conditions) == 1


def test_differentiation_between_the_two_failure_trajectories(s7_sessions):
    primary = derive_candidate_spec_v2(source(s7_sessions, "primary_failure"), name="probe")
    related = derive_candidate_spec_v2(source(s7_sessions, "related_failure"), name="probe")
    primary_patterns = {p.pattern_id for p in primary.audit.detected_patterns}
    related_patterns = {p.pattern_id for p in related.audit.detected_patterns}
    assert FAILED_CHECK_PATTERN not in primary_patterns
    assert FAILED_CHECK_PATTERN in related_patterns
    assert SPIRAL_PATTERN not in primary_patterns
    assert SPIRAL_PATTERN in related_patterns
    assert instruction_set(primary) != instruction_set(related)

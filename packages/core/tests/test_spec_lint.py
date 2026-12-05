"""G0 regression fixtures: the R2-att3 ambiguous spec shape must be rejected.

Real beta 2026-09-11: one aggregated run_tests check mapped to ALL four success
criteria let a 25%-complete task pass as DONE. `spec_lint` makes that shape
unexpressible; these fixtures pin the old shape to a hard failure and the
corrected shape to acceptance.
"""

from __future__ import annotations

import unittest

from veritas.contracts import TaskSpec
from veritas.spec_lint import spec_lint

# Inert fixture data: `spec_lint` never reads argv, so the interpreter here is a
# placeholder. It used to be a path into one developer's virtualenv, which made the
# repo unreadable as someone else's machine and implied a runtime that no assertion
# depends on.
PY = "python"


def r2_old_ambiguous_spec() -> TaskSpec:
    """Exactly the shape that produced the R2-att3 false DONE."""
    return TaskSpec(
        task_id="r2-att3-fixture",
        repo_root=".",
        request="add scope-based memory expiry",
        success_conditions=[
            {"criterion_id": "C1", "description": "expire_scope on both layers", "evidence_method": "run_tests"},
            {"criterion_id": "C2", "description": "forget_scope on VeritasApp", "evidence_method": "run_tests"},
            {"criterion_id": "C3", "description": "forget CLI command", "evidence_method": "run_tests"},
            {"criterion_id": "C4", "description": "tests added and passing", "evidence_method": "run_tests"},
        ],
        verification_plan=[
            {
                "check_id": "V1",
                "criterion_ids": ["C1", "C2", "C3", "C4"],  # the ambiguous blanket mapping
                "argv": [PY, "-m", "pytest", "tests/test_memory.py", "tests/test_dailydriver.py", "-q"],
                "cwd": ".",
            }
        ],
    )


def r2_corrected_spec() -> TaskSpec:
    return TaskSpec(
        task_id="r2-corrected-fixture",
        repo_root=".",
        request="add scope-based memory expiry",
        success_conditions=[
            {"criterion_id": "C1", "description": "expire_scope on both layers", "evidence_method": "run_tests"},
            {"criterion_id": "C2", "description": "forget_scope on VeritasApp", "evidence_method": "run_tests"},
            {"criterion_id": "C3", "description": "forget CLI command", "evidence_method": "run_tests"},
            {"criterion_id": "C4", "description": "tests added and passing", "evidence_method": "run_tests"},
        ],
        verification_plan=[
            {"check_id": "V1", "criterion_ids": ["C1", "C4"], "argv": [PY, "-m", "pytest", "tests/test_memory.py", "tests/test_dailydriver.py", "-q"], "cwd": "."},
            {"check_id": "V2", "criterion_ids": ["C2"], "argv": [PY, "-c", "import sys; sys.path.insert(0,'src'); from veritas.dailydriver import VeritasApp; assert hasattr(VeritasApp, 'forget_scope')"], "cwd": "."},
            {"check_id": "V3", "criterion_ids": ["C3"], "argv": [PY, "scripts/veritas_cli.py", "forget", "--repo", ".", "--scope", "project:x"], "cwd": "."},
        ],
    )


class SpecLintRegressionFixturesTests(unittest.TestCase):
    def test_r2_att3_ambiguous_spec_is_rejected(self):
        errors = spec_lint(r2_old_ambiguous_spec())
        self.assertTrue(errors, "the ambiguous blanket mapping must be rejected")
        self.assertTrue(any("covers ALL criteria" in error for error in errors), errors)

    def test_corrected_explicit_mapping_passes(self):
        errors = spec_lint(r2_corrected_spec())
        self.assertEqual(errors, [])

    def test_unknown_criterion_id_is_rejected(self):
        spec = r2_corrected_spec()
        spec.verification_plan[0].criterion_ids = ["C1", "NOPE"]
        errors = spec_lint(spec)
        self.assertTrue(any("unknown criterion 'NOPE'" in error for error in errors), errors)

    def test_duplicate_criterion_in_one_check_is_rejected(self):
        spec = r2_corrected_spec()
        spec.verification_plan[0].criterion_ids = ["C1", "C1"]
        errors = spec_lint(spec)
        self.assertTrue(any("more than once" in error for error in errors), errors)

    def test_single_criterion_empty_plan_is_legal_v01_minimum(self):
        spec = TaskSpec(
            task_id="demo",
            repo_root=".",
            request="read the readme",
            success_conditions=[{"criterion_id": "C1", "description": "read it", "evidence_method": "read_file"}],
        )
        self.assertEqual(spec_lint(spec), [])

    def test_multiple_criteria_with_empty_plan_is_rejected(self):
        spec = TaskSpec(
            task_id="x",
            repo_root=".",
            request="two things",
            success_conditions=[
                {"criterion_id": "C1", "description": "one", "evidence_method": "read_file"},
                {"criterion_id": "C2", "description": "two", "evidence_method": "read_file"},
            ],
        )
        errors = spec_lint(spec)
        self.assertTrue(any("EMPTY verification plan" in error for error in errors), errors)


if __name__ == "__main__":
    unittest.main()

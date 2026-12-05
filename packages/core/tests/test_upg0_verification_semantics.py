"""UPG0 / UPG1 — the ONE declared-check evaluation, and negative (expected-non-zero) checks.

Plan: §5.1.1 (ResultMatchV1), §9 UPG0 bullet 2 (fix the verification semantics), §10.1 A03, §10.3.

The defect this module was written to see red first, reproduced against the pre-fix code::

    RuleVerifier.DeclaredCheckExecution.satisfied returned True only when
    observation.status == ObservationStatus.SUCCEEDED.

    expected_exit=1, actual exit 1 -> satisfied False   (plan A03 requires True)
    expected_exit=1, actual exit 0 -> satisfied True    (plan A03 requires False)

That is exactly inverted for every negative check: ObservationStatus.SUCCEEDED is this product word
for "the call went as asked", and it coincides with exit-0 only by accident. A declared check may
legitimately require exit 1 - a test that must reject input, a linter expected to find one violation
- and judging it on the status label made "it rejected the bad input" read as failure while "it
accepted the bad input" read as success.

§10.3 warns the component test alone is not enough: the result must reach the real gate. So
TestTheFixReachesTheTestsGate drives a full RuleVerifier.verify() and asserts the Tests Gate itself
flips - a fix confined to a helper would leave that red.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from veritas.contracts import Criterion, Observation, ObservationStatus, TaskSpec, VerificationCheck
from veritas.state import RunState
from veritas.verifier import DeclaredCheckExecution, RuleVerifier, evaluate_check

NEGATIVE_ARGV = ["python", "-m", "pytest", "-k", "rejects_bad_input"]
POSITIVE_ARGV = ["python", "-m", "pytest", "-k", "happy_path"]


def observation(argv, exit_code, status, invocation_id="inv-1"):
    """A run_tests observation carrying BOTH a status and the real exit code."""
    return Observation(
        invocation_id=invocation_id,
        tool="run_tests",
        status=status,
        exit_code=exit_code,
        data={"argv": argv, "results": [{"argv": argv, "status": str(status), "exit_code": exit_code}]},
    )


def check(argv, expected_exit, criterion_ids=("crit-1",), check_id="chk-1"):
    return VerificationCheck(
        check_id=check_id,
        criterion_ids=list(criterion_ids),
        argv=list(argv),
        expected_exit=expected_exit,
    )


def execution(argv, exit_code, status, expected_exit, *, identity=True):
    return DeclaredCheckExecution(
        check=check(argv, expected_exit),
        observation=observation(argv, exit_code, status),
        command_identity_match=identity,
        status=status,
    )


def spec_with(declared_check):
    """A minimal TaskSpec whose single criterion is covered by one declared check."""
    return TaskSpec(
        task_id="task-upg0",
        spec_version=1,
        repo_root=".",
        request="exercise one declared check",
        allowed_paths=["."],
        success_conditions=[
            Criterion(criterion_id="crit-1", description="the declared check holds", evidence_method="run_tests"),
        ],
        verification_plan=[declared_check],
    )


class TestNegativeExitIsEvaluatedAgainstTheDeclaredCheck(unittest.TestCase):
    """§10.3 case, both directions, plus the positive cases that must not regress."""

    def test_expected_exit_one_with_actual_exit_one_is_satisfied(self):
        """The pre-fix code returned False here. A03 requires True."""
        row = execution(NEGATIVE_ARGV, 1, ObservationStatus.FAILED, expected_exit=1)
        self.assertTrue(row.satisfied, "expected_exit=1 with actual exit 1 must satisfy the check")
        self.assertIsNone(evaluate_check(row.check, row.observation, True))

    def test_expected_exit_one_with_actual_exit_zero_is_not_satisfied(self):
        """The pre-fix code returned True here - the dangerous direction."""
        row = execution(NEGATIVE_ARGV, 0, ObservationStatus.SUCCEEDED, expected_exit=1)
        self.assertFalse(row.satisfied, "expected_exit=1 with actual exit 0 must NOT satisfy")

    def test_expected_exit_zero_with_actual_exit_zero_is_satisfied(self):
        row = execution(POSITIVE_ARGV, 0, ObservationStatus.SUCCEEDED, expected_exit=0)
        self.assertTrue(row.satisfied)

    def test_expected_exit_zero_with_actual_exit_one_is_not_satisfied(self):
        row = execution(POSITIVE_ARGV, 1, ObservationStatus.FAILED, expected_exit=0)
        self.assertFalse(row.satisfied)

    def test_the_raw_execution_fact_is_not_rewritten(self):
        """§5.1: the raw exit fact is preserved. The evaluator interprets; it never edits."""
        row = execution(NEGATIVE_ARGV, 1, ObservationStatus.FAILED, expected_exit=1)
        self.assertEqual(row.observation.exit_code, 1)
        self.assertEqual(row.observation.status, ObservationStatus.FAILED)
        self.assertTrue(row.satisfied)


class TestAnIncompleteOutcomeIsNeverSatisfied(unittest.TestCase):
    """§5.1.1: timeout/cancel/UNKNOWN/partial capture cannot become evidence of a match."""

    def test_outcome_unknown_is_not_satisfied_even_with_a_matching_exit(self):
        row = execution(NEGATIVE_ARGV, 1, ObservationStatus.OUTCOME_UNKNOWN, expected_exit=1)
        self.assertFalse(row.satisfied, "an unknown outcome is not proof that the check ran")
        self.assertEqual(row.exit_fact.complete, False)

    def test_denied_is_not_satisfied(self):
        row = execution(NEGATIVE_ARGV, 1, ObservationStatus.DENIED, expected_exit=1)
        self.assertFalse(row.satisfied)

    def test_a_command_that_never_ran_is_not_satisfied(self):
        row = DeclaredCheckExecution(check=check(NEGATIVE_ARGV, 1), observation=None, command_identity_match=False, status=None)
        self.assertFalse(row.satisfied)

    def test_an_absent_exit_code_is_not_a_zero_exit(self):
        """§6.1/§3 B05: missing information must not become a precise 0."""
        observed = Observation(invocation_id="i", tool="run_tests", status=ObservationStatus.SUCCEEDED)
        self.assertIsNone(observed.exit_code)
        row = DeclaredCheckExecution(check=check(POSITIVE_ARGV, 0), observation=observed, command_identity_match=True, status=ObservationStatus.SUCCEEDED)
        self.assertFalse(row.satisfied, "a SUCCEEDED status with no recorded exit is not proof of exit 0")

    def test_a_different_command_is_not_satisfied_however_it_exited(self):
        row = DeclaredCheckExecution(
            check=check(NEGATIVE_ARGV, 1),
            observation=observation(POSITIVE_ARGV, 1, ObservationStatus.FAILED),
            command_identity_match=False,
            status=ObservationStatus.FAILED,
        )
        self.assertFalse(row.satisfied)


class TestTheFixReachesTheTestsGate(unittest.TestCase):
    """§10.3: a component fix is not enough; the real gate must flip."""

    def _report(self, argv, exit_code, status, expected_exit):
        declared = check(argv, expected_exit)
        observed = observation(argv, exit_code, status)
        spec = spec_with(declared)
        state = RunState(run_id="run-upg0", task_id=spec.task_id)
        return RuleVerifier().verify(spec, state, [observed], {}, artifact_ref="workspace")

    def test_an_expected_exit_one_check_can_pass_the_tests_gate(self):
        """The gate the plan names: expected exit=1 proof must legally pass Core evidence."""
        report = self._report(NEGATIVE_ARGV, 1, ObservationStatus.FAILED, 1)
        gate = next(g for g in report.gates if g.gate == "Tests Gate")
        self.assertEqual(gate.status, "PASS", "expected_exit=1 with actual exit 1 must pass the Tests Gate; got %s: %s" % (gate.status, gate.reason))

    def test_an_expected_exit_one_check_fails_the_gate_when_it_exits_zero(self):
        """The negative control for the gate itself."""
        report = self._report(NEGATIVE_ARGV, 0, ObservationStatus.SUCCEEDED, 1)
        gate = next(g for g in report.gates if g.gate == "Tests Gate")
        self.assertNotEqual(gate.status, "PASS", "a check that exited 0 when 1 was required must not pass")


if __name__ == "__main__":
    unittest.main()

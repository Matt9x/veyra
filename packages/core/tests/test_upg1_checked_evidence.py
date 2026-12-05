"""UPG1 — CheckedEvidence: the one check evaluation, and what it must never authorise.

Plan §9 UPG1 requires VerificationDemand/CheckedEvidence, and §4.3.4 states how a verdict is
reached:

    "编程检查根据真实退出码、结果条件、证据新鲜度与意图覆盖判定。主观结论进入人工验收，
     不用模型评分替代。"

§5.1 adds the distinction this module is really about: a non-zero process exit and "the check
was not satisfied" are NOT the same concept. A negative check expected to exit 1 can be
satisfied BY a complete exit-1 fact, while the raw execution fact stays exactly as recorded.

This module drives the real evaluate_check and the real RuleVerifier.verify, so it is a gate
test rather than a helper test: §10.3 warns that a component fix which the full gate still
rejects is not a fix.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from veritas.result_match_binding import admit_fresh_matcher, HostMatcherAdmission

def bound_matcher(raw):
    return admit_fresh_matcher(raw, host=HostMatcherAdmission(actor_id='test-host', origin='trusted_template', decision_id='fixture')) if raw else {}

from veritas.contracts import Criterion, Observation, ObservationStatus, TaskSpec, VerificationCheck
from veritas.state import RunState
from veritas.verifier import RuleVerifier, evaluate_check

ARGV = ["python", "-m", "app"]


def observation(exit_code, status=None, *, truncated=False, invocation="inv-1"):
    resolved = status if status is not None else (
        ObservationStatus.SUCCEEDED if exit_code == 0 else ObservationStatus.FAILED
    )
    row = {"argv": ARGV, "status": str(resolved), "exit_code": exit_code, "data": {}}
    return Observation(
        invocation_id=invocation,
        tool="run_tests",
        status=resolved,
        exit_code=exit_code,
        truncated=truncated,
        data={"results": [row]},
    )


def check(expected_exit=0, *, result_match=None):
    return VerificationCheck(
        check_id="V01",
        criterion_ids=["C1"],
        argv=list(ARGV),
        expected_exit=expected_exit,
        result_match=bound_matcher(result_match or {}),
    )


def spec_for(declared_check):
    return TaskSpec(
        task_id="t",
        spec_version=1,
        repo_root=".",
        request="reach the declared check",
        allowed_paths=["."],
        success_conditions=[Criterion(criterion_id="C1", description="holds", evidence_method="run_tests")],
        verification_plan=[declared_check],
    )


def report_for(declared_check, observed):
    return RuleVerifier().verify(
        spec_for(declared_check), RunState(run_id="r", task_id="t"), [observed], {}, artifact_ref="workspace"
    )


def gate_named(report):
    return next(gate for gate in report.gates if gate.gate == "Tests Gate")


class TestANonZeroExitIsNotAFailureByItself(unittest.TestCase):
    """§5.1: "process exit code != 0" and "the check was not met" are different concepts."""

    def test_expected_exit_one_is_met_by_a_complete_exit_one(self):
        reason = evaluate_check(check(1), observation(1), True)
        self.assertIsNone(reason, "a negative check must be satisfiable by its declared exit")

    def test_expected_exit_one_is_not_met_by_exit_zero(self):
        self.assertIsNotNone(evaluate_check(check(1), observation(0), True))

    def test_the_raw_execution_fact_is_unchanged_after_evaluation(self):
        observed = observation(1)
        evaluate_check(check(1), observed, True)
        self.assertEqual(observed.exit_code, 1)
        self.assertEqual(observed.status, ObservationStatus.FAILED)

    def test_an_incomplete_exit_is_never_a_satisfied_check(self):
        for status in (ObservationStatus.OUTCOME_UNKNOWN, ObservationStatus.DENIED):
            with self.subTest(status=status):
                self.assertIsNotNone(evaluate_check(check(1), observation(1, status), True))


class TestTheVerdictReachesTheRealGate(unittest.TestCase):
    """§10.3: the evaluation must change a real gate, not just a helper return value."""

    def test_a_negative_check_can_pass_the_gate_named(self):
        gate = gate_named(report_for(check(1), observation(1)))
        self.assertEqual(gate.status, "PASS", "got %s: %s" % (gate.status, gate.reason))

    def test_a_negative_check_that_exited_zero_fails_the_gate_named(self):
        gate = gate_named(report_for(check(1), observation(0)))
        self.assertNotEqual(gate.status, "PASS")

    def test_an_ordinary_positive_check_still_passes_the_gate(self):
        gate = gate_named(report_for(check(0), observation(0)))
        self.assertEqual(gate.status, "PASS", "got %s: %s" % (gate.status, gate.reason))

    def test_a_truncated_capture_cannot_satisfy_a_result_match(self):
        """§5.1.1: a clipped stream is not proof, so the gate must not pass on it."""
        declared = check(1, result_match={"stdout_contains": ["rejected"]})
        observed = observation(1, truncated=True)
        gate = gate_named(report_for(declared, observed))
        self.assertNotEqual(gate.status, "PASS")


class TestACheckCannotBeSatisfiedByAnUnrelatedCommand(unittest.TestCase):
    """Only the declared check's OWN command may satisfy it (§5.1.1)."""

    def test_an_observation_that_ran_a_different_command_does_not_satisfy(self):
        observed = Observation(
            invocation_id="inv-1",
            tool="run_tests",
            status=ObservationStatus.SUCCEEDED,
            exit_code=0,
            data={
                "results": [
                    {"argv": ["python", "-m", "something_else"], "status": "SUCCEEDED", "exit_code": 0, "data": {}}
                ]
            },
        )
        executions = RuleVerifier._declared_check_executions(spec_for(check(0)), [observed])
        self.assertFalse(
            executions[0].satisfied,
            "an unrelated command must not stand in for the declared check",
        )


class TestSubjectiveConclusionsDoNotBecomeMechanicalPasses(unittest.TestCase):
    """§4.3.4: a subjective conclusion goes to human acceptance, not to a model score."""

    def test_the_gate_named_is_not_applicable_when_no_plan_is_declared(self):
        spec = TaskSpec(
            task_id="t",
            spec_version=1,
            repo_root=".",
            request="explain the module",
            allowed_paths=["."],
            success_conditions=[Criterion(criterion_id="C1", description="explained", evidence_method="read_file")],
        )
        report = RuleVerifier().verify(spec, RunState(run_id="r", task_id="t"), [], {}, artifact_ref="workspace")
        gate = gate_named(report)
        self.assertEqual(gate.status, "NOT_APPLICABLE", "no plan means the gate must not silently pass")

    def test_a_gate_that_is_absent_is_distinguishable_from_one_that_passed(self):
        """A gate that simply disappears reads as a pass; the report must name it."""
        spec = TaskSpec(
            task_id="t",
            spec_version=1,
            repo_root=".",
            request="explain",
            allowed_paths=["."],
            success_conditions=[Criterion(criterion_id="C1", description="explained", evidence_method="read_file")],
        )
        report = RuleVerifier().verify(spec, RunState(run_id="r", task_id="t"), [], {}, artifact_ref="workspace")
        self.assertIn("Tests Gate", [gate.gate for gate in report.gates])


if __name__ == "__main__":
    unittest.main()

import unittest

from pydantic import ValidationError

from veritas.contracts import (
    ActorDecision,
    Budget,
    Criterion,
    ExecutionPlan,
    Observation,
    ObservationStatus,
    SideEffectOutcome,
    TaskSpec,
    VerificationCheck,
)


class ContractTests(unittest.TestCase):
    def test_budget_rejects_boolean_as_integer(self):
        with self.assertRaises(ValidationError):
            Budget(max_tool_calls=True)

    def test_tool_decision_requires_tool_name_and_arguments(self):
        with self.assertRaises(ValidationError):
            ActorDecision(kind="tool_call")

    def test_propose_finish_cannot_contain_a_tool_name(self):
        with self.assertRaises(ValidationError):
            ActorDecision(
                kind="propose_finish",
                name="read_file",
                criterion_evidence_refs={"C1": ["obs-1"]},
                rationale="looks complete",
            )

    def test_execution_plan_digest_changes_when_arguments_change(self):
        first = ExecutionPlan(
            invocation_id="inv-1",
            tool="read_file",
            args={"path": "src/a.py"},
            cwd=".",
            effect_class="read",
            timeout_s=10,
            baseline_ref="base-1",
        )
        second = first.model_copy(update={"args": {"path": "src/b.py"}})
        self.assertNotEqual(first.plan_digest, second.plan_digest)

    def test_unknown_side_effect_is_not_success(self):
        observation = Observation(
            invocation_id="inv-2",
            tool="run_command",
            status=ObservationStatus.OUTCOME_UNKNOWN,
            side_effect_outcome=SideEffectOutcome.UNKNOWN,
            error_class="TIMEOUT",
        )
        self.assertNotEqual(observation.status, ObservationStatus.SUCCEEDED)
        self.assertEqual(observation.side_effect_outcome, SideEffectOutcome.UNKNOWN)

    def test_task_spec_keeps_success_conditions_and_verification_plan(self):
        spec = TaskSpec(
            task_id="task-1",
            repo_root=".",
            request="fix the value",
            success_conditions=[Criterion(criterion_id="C1", description="value is 2", evidence_method="read_file")],
            verification_plan=[
                VerificationCheck(
                    check_id="T1",
                    criterion_ids=["C1"],
                    argv=["python", "-m", "unittest"],
                )
            ],
        )
        self.assertEqual(spec.success_conditions[0].criterion_id, "C1")
        self.assertEqual(spec.verification_plan[0].check_id, "T1")


if __name__ == "__main__":
    unittest.main()

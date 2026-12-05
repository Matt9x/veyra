"""PC-07 locks -- per-check verification state and bounded post-write feedback."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from veritas.context import ContextBuilder
from veritas.contracts import Criterion, Observation, ObservationStatus, TaskSpec, VerificationCheck
from veritas.state import RunState
from veritas.verification_debt import (
    STATUS_FAILED,
    STATUS_FRESH_PASS,
    STATUS_NOT_RUN,
    VerificationDebt,
)


def make_spec(root: Path, count: int = 3) -> TaskSpec:
    criteria = [
        Criterion(criterion_id=f"C{index}", description=f"criterion {index}", evidence_method="run_tests")
        for index in range(1, count + 1)
    ]
    checks = [
        VerificationCheck(
            check_id=f"V{index}",
            criterion_ids=[f"C{index}"],
            argv=["python", "-c", f"print('V{index}')"],
        )
        for index in range(1, count + 1)
    ]
    return TaskSpec(
        task_id="pc07",
        repo_root=str(root),
        request="preserve post-write verification feedback",
        allowed_paths=["src"],
        success_conditions=criteria,
        verification_plan=checks,
        budget={"max_tool_calls": 80, "max_model_requests": 80},
    )


def result(argv: list[str], *, passed: bool, exit_code: object, stdout: str = "", stderr: str = "") -> dict:
    return {
        "argv": list(argv),
        "status": "SUCCEEDED" if passed else "FAILED",
        "exit_code": exit_code,
        "data": {"stdout": stdout, "stderr": stderr},
    }


def record_mutation(debt: VerificationDebt) -> None:
    debt.record(tool="apply_patch", status="SUCCEEDED", data={}, tool_index=1, affected_files=["src/a.py"])


def feedback_by_check(debt: VerificationDebt) -> dict[str, dict]:
    return {item["check_id"]: item for item in debt.latest_verification_feedback()}


def zone_payload(context: str, zone: str) -> dict:
    line = next(line for line in context.splitlines() if line.startswith(f"⟦{zone}:"))
    return json.loads(line.split("⟧ ", 1)[1])


class PC07DebtTests(unittest.TestCase):
    def test_mixed_batch_preserves_each_check_result_not_aggregate_status(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = make_spec(root)
            debt = VerificationDebt(spec)
            record_mutation(debt)
            debt.record(
                tool="run_tests",
                status="FAILED",
                tool_index=2,
                data={
                    "results": [
                        result(spec.verification_plan[0].argv, passed=True, exit_code=0, stdout="V1 ok"),
                        result(
                            spec.verification_plan[1].argv,
                            passed=False,
                            exit_code=1,
                            stderr="PC07_MIXED_BATCH_FAILURE",
                        ),
                    ]
                },
            )

        self.assertEqual(debt.check_status["V1"], STATUS_FRESH_PASS)
        self.assertEqual(debt.check_status["V2"], STATUS_FAILED)
        self.assertEqual(debt.check_status["V3"], STATUS_NOT_RUN)
        self.assertTrue(debt.verification_debt_active)
        feedback = feedback_by_check(debt)
        self.assertEqual(feedback["V1"]["status"], "PASS")
        self.assertEqual(feedback["V2"]["status"], "FAIL")
        self.assertEqual(feedback["V2"]["exit_code"], 1)
        self.assertEqual(feedback["V2"]["criteria"], ["C2"])
        self.assertIn("PC07_MIXED_BATCH_FAILURE", feedback["V2"]["diagnostic"])

    def test_subset_pass_does_not_clear_unexecuted_checks_or_global_debt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = make_spec(root)
            debt = VerificationDebt(spec)
            record_mutation(debt)
            debt.record(
                tool="run_tests",
                status="SUCCEEDED",
                tool_index=2,
                data={
                    "results": [
                        result(spec.verification_plan[1].argv, passed=True, exit_code=0),
                        result(spec.verification_plan[2].argv, passed=True, exit_code=0),
                    ]
                },
            )

        self.assertEqual(debt.check_status["V1"], STATUS_NOT_RUN)
        self.assertEqual(debt.check_status["V2"], STATUS_FRESH_PASS)
        self.assertEqual(debt.check_status["V3"], STATUS_FRESH_PASS)
        self.assertTrue(debt.verification_debt_active)
        self.assertEqual(debt.completion_readiness()["verification_stale_or_not_run"], ["V1"])

    def test_missing_per_result_status_and_exit_code_does_not_use_the_batch_status(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = make_spec(root, count=1)
            debt = VerificationDebt(spec)
            record_mutation(debt)
            debt.record(
                tool="run_tests",
                status="SUCCEEDED",
                tool_index=2,
                data={"results": [{"argv": list(spec.verification_plan[0].argv)}]},
            )

        self.assertEqual(debt.check_status["V1"], STATUS_NOT_RUN)
        self.assertTrue(debt.verification_debt_active)

    def test_conflicting_status_and_exit_code_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = make_spec(root, count=1)
            debt = VerificationDebt(spec)
            record_mutation(debt)
            debt.record(
                tool="run_tests",
                status="SUCCEEDED",
                tool_index=2,
                data={"results": [result(spec.verification_plan[0].argv, passed=True, exit_code=1)]},
            )

        self.assertEqual(debt.check_status["V1"], STATUS_FAILED)
        self.assertTrue(debt.verification_debt_active)

    def test_non_scalar_result_status_fails_closed_without_crashing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = make_spec(root, count=1)
            debt = VerificationDebt(spec)
            record_mutation(debt)
            debt.record(
                tool="run_tests",
                status="SUCCEEDED",
                tool_index=2,
                data={"results": [{"argv": list(spec.verification_plan[0].argv), "status": []}]},
            )

        self.assertEqual(debt.check_status["V1"], STATUS_FAILED)
        self.assertTrue(debt.verification_debt_active)

    def test_duplicate_results_for_one_check_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = make_spec(root, count=1)
            debt = VerificationDebt(spec)
            record_mutation(debt)
            debt.record(
                tool="run_tests",
                status="FAILED",
                tool_index=2,
                data={
                    "results": [
                        result(spec.verification_plan[0].argv, passed=True, exit_code=0),
                        result(spec.verification_plan[0].argv, passed=False, exit_code=1),
                    ]
                },
            )

        self.assertEqual(debt.check_status["V1"], STATUS_FAILED)
        self.assertTrue(debt.verification_debt_active)
        self.assertIn("ambiguous", feedback_by_check(debt)["V1"]["diagnostic"])

    def test_verification_wording_distinguishes_none_from_failed_or_partial_run(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = make_spec(root)
            debt = VerificationDebt(spec)
            record_mutation(debt)
            before = "\n".join(debt.unverified_change_lines())
            debt.record(
                tool="run_tests",
                status="FAILED",
                tool_index=2,
                data={"results": [result(spec.verification_plan[0].argv, passed=False, exit_code=1, stderr="PC07_WORDING_FAILURE")]},
            )
            after = "\n".join(debt.unverified_change_lines())

        self.assertIn("No verification has run after the latest mutation.", before)
        self.assertNotIn("No verification has run after the latest mutation.", after)
        self.assertIn("Verification has run since the latest mutation", after)

    def test_unmatched_verification_attempt_has_distinct_truthful_wording(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = make_spec(root, count=1)
            debt = VerificationDebt(spec)
            record_mutation(debt)
            debt.record(
                tool="run_tests",
                status="FAILED",
                tool_index=2,
                data={"results": [{"status": "FAILED", "exit_code": 1}]},
            )

        wording = "\n".join(debt.unverified_change_lines())
        self.assertNotIn("No verification has run after the latest mutation.", wording)
        self.assertIn("no declared check result could be associated", wording)


class PC07ContextFeedbackTests(unittest.TestCase):
    def test_latest_feedback_survives_z2_compaction(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = make_spec(root, count=2)
            debt = VerificationDebt(spec)
            record_mutation(debt)
            debt.record(
                tool="run_tests",
                status="FAILED",
                tool_index=2,
                data={
                    "results": [
                        result(spec.verification_plan[0].argv, passed=True, exit_code=0),
                        result(
                            spec.verification_plan[1].argv,
                            passed=False,
                            exit_code=7,
                            stderr="PC07_COMPACTION_FAILURE",
                        ),
                    ]
                },
            )
            observations = [
                Observation(
                    invocation_id=f"noise-{index}",
                    tool="run_command",
                    status=ObservationStatus.FAILED,
                    error_class="PROCESS_FAILED",
                    data={"stderr": "x" * 1_800},
                )
                for index in range(40)
            ]
            context = ContextBuilder(max_chars=3_500).build(
                spec,
                RunState(run_id="r", task_id="pc07"),
                observations,
                completion_readiness=debt.completion_readiness(),
            )

        # WP11: the extreme collapse keeps the deterministic working set
        # (recent failures / touched files / evidence refs) on top of the
        # truncation facts. This fixture's observations carry no failures,
        # files or refs, so every working-set list is empty -- the SHAPE is
        # what changed, not the surviving facts.
        collapsed = zone_payload(context, "Z2")["entries"]
        self.assertEqual(len(collapsed), 1)
        self.assertEqual(collapsed[0]["count"], 40)
        self.assertTrue(collapsed[0]["truncated"])
        # The fixture's 40 PROCESS_FAILED observations are exactly what the
        # working set exists to preserve: the last three failures survive the
        # collapse (the repair facts the pre-WP11 collapse threw away).
        working_set = collapsed[0]["working_set"]
        self.assertEqual(len(working_set["recent_failures"]), 3)
        self.assertEqual(
            working_set["recent_failures"][-1],
            {"tool": "run_command", "error_class": "PROCESS_FAILED", "invocation_id": "noise-39"},
        )
        self.assertEqual(working_set["touched_files"], [])
        self.assertEqual(working_set["evidence_refs"], [])
        self.assertIn("PC07_COMPACTION_FAILURE", context)
        self.assertIn('"check_id":"V2"', context)
        self.assertIn('"status":"PASS"', context)

    def test_feedback_has_a_deterministic_per_check_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = make_spec(root, count=20)
            debt = VerificationDebt(spec)
            debt.record(
                tool="run_tests",
                status="FAILED",
                tool_index=1,
                data={
                    "results": [
                        result(check.argv, passed=False, exit_code=1, stderr="PC07_BOUND " + "x" * 2_000)
                        for check in spec.verification_plan
                    ]
                },
            )

        feedback = debt.latest_verification_feedback()
        self.assertLessEqual(len(feedback), 12)
        self.assertTrue(all(len(item["diagnostic"]) <= 400 for item in feedback))

    def test_feedback_preserves_a_front_loaded_failure_token(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = make_spec(root, count=1)
            debt = VerificationDebt(spec)
            record_mutation(debt)
            debt.record(
                tool="run_tests",
                status="FAILED",
                tool_index=2,
                data={
                    "results": [
                        result(
                            spec.verification_plan[0].argv,
                            passed=False,
                            exit_code=1,
                            stderr="PC07_FRONT_TOKEN " + "x" * 1_000,
                        )
                    ]
                },
            )

        self.assertIn("PC07_FRONT_TOKEN", feedback_by_check(debt)["V1"]["diagnostic"])

    def test_feedback_bounds_an_invalid_exit_code(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = make_spec(root, count=1)
            debt = VerificationDebt(spec)
            record_mutation(debt)
            debt.record(
                tool="run_tests",
                status="FAILED",
                tool_index=2,
                data={"results": [result(spec.verification_plan[0].argv, passed=False, exit_code="E" * 5_000)]},
            )

        self.assertLessEqual(len(str(feedback_by_check(debt)["V1"]["exit_code"])), 32)

    def test_feedback_keeps_failures_before_passes_when_the_bound_is_reached(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = make_spec(root, count=20)
            debt = VerificationDebt(spec)
            debt.record(
                tool="run_tests",
                status="FAILED",
                tool_index=1,
                data={
                    "results": [
                        result(check.argv, passed=index <= 15, exit_code=0 if index <= 15 else 1, stderr=f"FAIL_{check.check_id}")
                        for index, check in enumerate(spec.verification_plan, start=1)
                    ]
                },
            )

        visible = {item["check_id"] for item in debt.latest_verification_feedback()}
        self.assertTrue({f"V{index}" for index in range(16, 21)}.issubset(visible))

    def test_ambiguous_suffix_matches_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = make_spec(root, count=2).model_copy(
                update={
                    "verification_plan": [
                        VerificationCheck(check_id="V1", criterion_ids=["C1"], argv=["python", "-c", "print(1)"]),
                        VerificationCheck(check_id="V2", criterion_ids=["C2"], argv=["wrapper", "python", "-c", "print(1)"]),
                    ]
                }
            )
            debt = VerificationDebt(spec)
            record_mutation(debt)
            debt.record(
                tool="run_tests",
                status="SUCCEEDED",
                tool_index=2,
                data={"results": [result(spec.verification_plan[1].argv, passed=True, exit_code=0)]},
            )

        self.assertEqual(debt.check_status["V1"], STATUS_FAILED)
        self.assertEqual(debt.check_status["V2"], STATUS_FAILED)
        self.assertTrue(debt.verification_debt_active)


class PC07HistoricalReconstructionTests(unittest.TestCase):
    def test_flash_and_pro_shapes_keep_unexecuted_checks_honest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = make_spec(root, count=6)

            flash = VerificationDebt(spec)
            record_mutation(flash)
            flash.record(
                tool="run_tests",
                status="FAILED",
                tool_index=2,
                data={
                    "results": [
                        result(spec.verification_plan[0].argv, passed=True, exit_code=0),
                        *[
                            result(check.argv, passed=False, exit_code=1, stderr=f"FLASH_{check.check_id}")
                            for check in spec.verification_plan[1:]
                        ],
                    ]
                },
            )

            pro = VerificationDebt(spec)
            record_mutation(pro)
            pro.record(
                tool="run_tests",
                status="SUCCEEDED",
                tool_index=2,
                data={
                    "results": [
                        result(spec.verification_plan[1].argv, passed=True, exit_code=0),
                        result(spec.verification_plan[2].argv, passed=True, exit_code=0),
                    ]
                },
            )

        self.assertEqual(flash.check_status["V1"], STATUS_FRESH_PASS)
        self.assertEqual([flash.check_status[f"V{index}"] for index in range(2, 7)], [STATUS_FAILED] * 5)
        self.assertEqual([pro.check_status["V1"], pro.check_status["V4"], pro.check_status["V5"], pro.check_status["V6"]], [STATUS_NOT_RUN] * 4)
        self.assertTrue(pro.verification_debt_active)


if __name__ == "__main__":
    unittest.main()

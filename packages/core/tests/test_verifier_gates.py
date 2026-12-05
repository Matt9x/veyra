import tempfile
import unittest
from pathlib import Path

from veritas.contracts import (
    CURRENT_SPEC_VERSION,
    Criterion,
    EvidenceRecord,
    IntentAssertion,
    Observation,
    ObservationStatus,
    TaskSpec,
    VerificationCheck,
    VerificationConclusion,
)
from veritas.evidence_validity import EvidenceContext
from veritas.state import RunState
from veritas.verifier import _LINT_CANDIDATES, _TYPECHECK_CANDIDATES, RuleVerifier


def gate(report, name: str):
    for item in report.gates:
        if item.gate == name:
            return item
    raise AssertionError(f"gate {name} not present in {[g.gate for g in report.gates]}")


class VerifierGateTests(unittest.TestCase):
    def make_spec(self, root: Path, **updates) -> TaskSpec:
        spec = TaskSpec(
            task_id="task-gates",
            repo_root=str(root),
            request="change app.py",
            success_conditions=[Criterion(criterion_id="C1", description="behaviour is correct", evidence_method="run_tests")],
        )
        return spec.model_copy(update=updates) if updates else spec

    def evidence(self, run_id: str = "run-gates", criterion_id: str = "C1", invocation_id: str = "inv-1", locator: str = "patch:app.py", content_hash: str | None = None, spec_version: int = CURRENT_SPEC_VERSION):
        return EvidenceRecord(
            evidence_id=f"ev-{invocation_id}",
            run_id=run_id,
            source="apply_patch",
            locator=locator,
            artifact_ref="workspace",
            criterion_id=criterion_id,
            invocation_id=invocation_id,
            content_hash=content_hash,
            **EvidenceContext.current(spec_version).bindings(locator, content_hash),
        )

    def test_syntax_gate_fails_on_unparsable_changed_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("def broken(:\n", encoding="utf-8")
            spec = self.make_spec(root)
            state = RunState(run_id="run-gates", task_id=spec.task_id, phase="VERIFYING", veritas_files=["app.py"])
            report = RuleVerifier(workspace_root=root).verify(spec, state, [], {"C1": [self.evidence()]})
            self.assertEqual(gate(report, "Syntax Gate").status, "FAIL")
            self.assertEqual(report.conclusion, VerificationConclusion.REPAIR_REQUIRED)

    def test_syntax_gate_passes_on_valid_changed_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("value = 1\n", encoding="utf-8")
            spec = self.make_spec(root)
            state = RunState(run_id="run-gates", task_id=spec.task_id, phase="VERIFYING", veritas_files=["app.py"])
            report = RuleVerifier(workspace_root=root).verify(spec, state, [], {"C1": [self.evidence()]})
            self.assertEqual(gate(report, "Syntax Gate").status, "PASS")

    def test_checker_gates_report_unavailable_without_a_tool(self):
        """Corrected: a missing checker is UNAVAILABLE, not NOT_APPLICABLE.

        The old expectation ("is installed" -> NOT_APPLICABLE) made a check that
        never ran indistinguishable from a check that found nothing. Measured
        background: across the frozen 48-cell dataset both gates were
        NOT_APPLICABLE 38/38 times while the report still concluded PASS.
        """
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("value = 1\n", encoding="utf-8")
            spec = self.make_spec(root)
            state = RunState(run_id="run-gates", task_id=spec.task_id, phase="VERIFYING", veritas_files=["app.py"])
            report = RuleVerifier(workspace_root=root).verify(spec, state, [], {"C1": [self.evidence()]})
            if RuleVerifier(workspace_root=root)._resolve_checker(_TYPECHECK_CANDIDATES) is None:
                self.assertEqual(gate(report, "Typecheck Gate").status, "UNAVAILABLE")
                self.assertIn("did not run", gate(report, "Typecheck Gate").reason)
            if RuleVerifier(workspace_root=root)._resolve_checker(_LINT_CANDIDATES) is None:
                self.assertEqual(gate(report, "Lint Gate").status, "UNAVAILABLE")
                self.assertIn("Lint Gate", report.coverage.unavailable_checks)

    def test_security_gate_blocks_destructive_command(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = self.make_spec(root)
            state = RunState(run_id="run-gates", task_id=spec.task_id, phase="VERIFYING")
            observation = Observation(
                invocation_id="inv-1",
                tool="run_command",
                status=ObservationStatus.SUCCEEDED,
                data={"argv": ["rm", "-rf", "src"]},
            )
            report = RuleVerifier(workspace_root=root).verify(spec, state, [observation], {"C1": [self.evidence()]})
            self.assertEqual(gate(report, "Security/Destructive Gate").status, "FAIL")
            self.assertEqual(report.conclusion, VerificationConclusion.REPAIR_REQUIRED)

    def test_security_gate_blocks_change_outside_allowed_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = self.make_spec(root, allowed_paths=["app.py"])
            state = RunState(run_id="run-gates", task_id=spec.task_id, phase="VERIFYING", veritas_files=["config/lock.json"])
            report = RuleVerifier(workspace_root=root).verify(spec, state, [], {"C1": [self.evidence()]})
            self.assertEqual(gate(report, "Security/Destructive Gate").status, "FAIL")

    def test_security_gate_blocks_credential_file_change(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = self.make_spec(root)
            state = RunState(run_id="run-gates", task_id=spec.task_id, phase="VERIFYING", veritas_files=[".env"])
            report = RuleVerifier(workspace_root=root).verify(spec, state, [], {"C1": [self.evidence()]})
            self.assertEqual(gate(report, "Security/Destructive Gate").status, "FAIL")

    def test_regression_gate_detects_a_previously_passing_check(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = self.make_spec(root)
            state = RunState(run_id="run-gates", task_id=spec.task_id, phase="VERIFYING")
            passed = Observation(invocation_id="inv-passed", tool="run_tests", status=ObservationStatus.SUCCEEDED, data={"results": [{"argv": ["python", "-m", "unittest"]}]})
            failed = Observation(invocation_id="inv-failed", tool="run_tests", status=ObservationStatus.FAILED, data={"results": [{"argv": ["python", "-m", "unittest"]}]})
            report = RuleVerifier(workspace_root=root).verify(spec, state, [passed, failed], {"C1": [self.evidence(invocation_id="inv-passed")]})
            self.assertEqual(gate(report, "Regression Gate").status, "FAIL")
            self.assertEqual(report.conclusion, VerificationConclusion.REPAIR_REQUIRED)

    def test_regression_gate_is_not_applicable_without_repeated_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = self.make_spec(root)
            state = RunState(run_id="run-gates", task_id=spec.task_id, phase="VERIFYING")
            passed = Observation(invocation_id="inv-passed", tool="run_tests", status=ObservationStatus.SUCCEEDED, data={"results": [{"argv": ["python", "-m", "unittest"]}]})
            report = RuleVerifier(workspace_root=root).verify(spec, state, [passed], {"C1": [self.evidence(invocation_id="inv-passed")]})
            self.assertEqual(gate(report, "Regression Gate").status, "NOT_APPLICABLE")

    def test_final_goal_gate_requires_criterion_coverage_by_a_passing_check(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("value = 1\n", encoding="utf-8")
            spec = self.make_spec(
                root,
                verification_plan=[VerificationCheck(check_id="V01", criterion_ids=["C2"], argv=["python", "-m", "unittest"])],
            )
            state = RunState(run_id="run-gates", task_id=spec.task_id, phase="VERIFYING")
            passed = Observation(invocation_id="inv-passed", tool="run_tests", status=ObservationStatus.SUCCEEDED, data={"results": [{"argv": ["python", "-m", "unittest"]}]})
            report = RuleVerifier(workspace_root=root).verify(spec, state, [passed], {"C1": [self.evidence(invocation_id="inv-passed")]})
            self.assertEqual(gate(report, "Final Goal Gate").status, "FAIL")
            self.assertIn("uncovered:C1", report.blocking_items)

    def test_final_goal_gate_rejects_artifact_drift_after_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("value = 1\n", encoding="utf-8")
            spec = self.make_spec(root)
            state = RunState(run_id="run-gates", task_id=spec.task_id, phase="VERIFYING")
            report = RuleVerifier(workspace_root=root).verify(
                spec,
                state,
                [],
                {"C1": [self.evidence(locator="file:app.py#stale-hash", content_hash="stale-hash")]},
            )
            self.assertEqual(gate(report, "Final Goal Gate").status, "FAIL")

    def test_final_goal_gate_is_not_applicable_without_a_declared_check(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("def value():\n    return 1\n", encoding="utf-8")
            # The criterion's declared method must agree with the evidence that is
            # actually bound (a patch here). Since the P0 semantic-completion
            # repair, `evidence_method = run_tests` is no longer satisfiable by an
            # apply_patch record, so the shared `make_spec` default would be
            # rejected on the Intent Gate -- a different gate from the one under
            # test. The content anchor is likewise required now that any mutating
            # run needs one. The subject of this test is unchanged.
            spec = self.make_spec(
                root,
                success_conditions=[Criterion(criterion_id="C1", description="behaviour is correct", evidence_method="apply_patch")],
                intent_assertions=[
                    IntentAssertion(
                        assertion_id="a-value-symbol",
                        criterion_ids=["C1"],
                        kind="required_symbol",
                        params={"path": "app.py", "symbol": "value", "symbol_kind": "function"},
                    )
                ],
            )
            state = RunState(run_id="run-gates", task_id=spec.task_id, phase="VERIFYING", veritas_files=["app.py"])
            patched = Observation(invocation_id="inv-1", tool="apply_patch", status=ObservationStatus.SUCCEEDED, affected_files=["app.py"])
            report = RuleVerifier(workspace_root=root).verify(spec, state, [patched], {"C1": [self.evidence()]})
            self.assertEqual(gate(report, "Final Goal Gate").status, "NOT_APPLICABLE")
            self.assertEqual(report.conclusion, VerificationConclusion.PASS)

    def test_inapplicable_checks_do_not_produce_a_test_gate_pass(self):
        # B13/B14-style tasks: a declared but inapplicable check must not be
        # reported as a passing test run, and the run must not reach DONE.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("def value():\n    return 1\n", encoding="utf-8")
            spec = self.make_spec(
                root,
                verification_plan=[VerificationCheck(check_id="V01", criterion_ids=["C1"], argv=["python", "-m", "unittest"], applicable=False)],
                # the fixture mutates, so it states one content fact about the
                # artifact; the inapplicable-check behaviour is what is under test
                intent_assertions=[
                    IntentAssertion(
                        assertion_id="a-value-symbol",
                        criterion_ids=["C1"],
                        kind="required_symbol",
                        params={"path": "app.py", "symbol": "value", "symbol_kind": "function"},
                    )
                ],
            )
            state = RunState(run_id="run-gates", task_id=spec.task_id, phase="VERIFYING", veritas_files=["app.py"])
            patched = Observation(invocation_id="inv-1", tool="apply_patch", status=ObservationStatus.SUCCEEDED, affected_files=["app.py"])
            report = RuleVerifier(workspace_root=root).verify(spec, state, [patched], {"C1": [self.evidence()]})
            self.assertEqual(gate(report, "Tests Gate").status, "FAIL")
            self.assertEqual(gate(report, "Final Goal Gate").status, "NOT_APPLICABLE")
            self.assertEqual(report.conclusion, VerificationConclusion.REPAIR_REQUIRED)

    def test_gates_follow_the_declared_order(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("value = 1\n", encoding="utf-8")
            spec = self.make_spec(root, verification_plan=[VerificationCheck(check_id="V01", criterion_ids=["C1"], argv=["python", "-m", "unittest"])])
            state = RunState(run_id="run-gates", task_id=spec.task_id, phase="VERIFYING", veritas_files=["app.py"])
            passed = Observation(invocation_id="inv-passed", tool="run_tests", status=ObservationStatus.SUCCEEDED, data={"results": [{"argv": ["python", "-m", "unittest"]}]})
            report = RuleVerifier(workspace_root=root).verify(spec, state, [passed], {"C1": [self.evidence(invocation_id="inv-passed")]})
            names = [item.gate for item in report.gates]
            self.assertEqual(names[0], "Intent Gate")
            self.assertEqual(names[-1], "Final Goal Gate")
            self.assertEqual(report.conclusion, VerificationConclusion.PASS)


if __name__ == "__main__":
    unittest.main()

class NoOpCompletionGuardTests(unittest.TestCase):
    """B20-class protection: a DONE proposal without any successful patch must
    fail the Final Goal Gate when the task expects an artifact change."""

    def _evidence(self, criterion_id: str = "C1", invocation_id: str = "inv-t", locator: str = "patch:app.py"):
        return EvidenceRecord(
            evidence_id=f"ev-{invocation_id}",
            run_id="run-noop",
            source="read_file",
            locator=locator,
            artifact_ref="workspace",
            criterion_id=criterion_id,
            invocation_id=invocation_id,
            **EvidenceContext.current(CURRENT_SPEC_VERSION).bindings(locator),
        )

    def _spec(self, root, expects):
        return TaskSpec(
            task_id="task-noop",
            repo_root=str(root),
            request="make a change",
            expects_artifact_change=expects,
            success_conditions=[Criterion(criterion_id="C1", description="behavior", evidence_method="run_tests")],
            verification_plan=[VerificationCheck(check_id="V01", criterion_ids=["C1"], argv=["python", "-m", "unittest"])],
        )

    def _run_tests(self, invocation_id: str, status: ObservationStatus):
        """A faithful run_tests observation: the product always records the argv
        it actually ran, and the Tests Gate now proves command identity from it."""
        return Observation(
            invocation_id=invocation_id,
            tool="run_tests",
            status=status,
            exit_code=0 if status == ObservationStatus.SUCCEEDED else 1,
            data={"results": [{"argv": ["python", "-m", "unittest"], "status": status, "exit_code": 0 if status == ObservationStatus.SUCCEEDED else 1}]},
        )

    def test_noop_done_is_rejected_when_change_expected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = self._spec(root, True)
            state = RunState(run_id="run-noop", task_id=spec.task_id, phase="VERIFYING")
            tests = self._run_tests("inv-t", ObservationStatus.SUCCEEDED)
            report = RuleVerifier(workspace_root=root).verify(spec, state, [tests], {"C1": [self._evidence()]})
            self.assertEqual(gate(report, "Final Goal Gate").status, "FAIL")
            self.assertEqual(report.conclusion, VerificationConclusion.REPAIR_REQUIRED)

    def test_change_satisfies_the_guard(self):
        """A change the task's own declared check demonstrably distinguishes.

        Since the P0 semantic-completion repair, "a patch was made and the
        trailing checks are green" is no longer sufficient for a task that
        expects an artifact change: green checks that never discriminated the
        behaviour are exactly what an irrelevant comment-only patch produces.
        The check here fails before the edit and passes after it, which is the
        deterministic behavioural anchor (see
        tests/test_verifier_semantic_completion.py for the negative controls).
        """
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("x = 1\n", encoding="utf-8")
            spec = self._spec(root, True)
            state = RunState(run_id="run-noop", task_id=spec.task_id, phase="VERIFYING")
            argv = ["python", "-m", "unittest"]
            before = Observation(
                invocation_id="inv-before",
                tool="run_tests",
                status=ObservationStatus.FAILED,
                data={"results": [{"argv": argv, "status": ObservationStatus.FAILED, "exit_code": 1}]},
            )
            patched = Observation(invocation_id="inv-p", tool="apply_patch", status=ObservationStatus.SUCCEEDED, affected_files=["app.py"])
            after = Observation(
                invocation_id="inv-t",
                tool="run_tests",
                status=ObservationStatus.SUCCEEDED,
                data={"results": [{"argv": argv, "status": ObservationStatus.SUCCEEDED, "exit_code": 0}]},
            )
            report = RuleVerifier(workspace_root=root).verify(spec, state, [before, patched, after], {"C1": [self._evidence()]})
            self.assertEqual(gate(report, "Final Goal Gate").status, "PASS")

    def test_guard_is_inert_when_flag_absent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = self._spec(root, None)
            state = RunState(run_id="run-noop", task_id=spec.task_id, phase="VERIFYING")
            tests = self._run_tests("inv-t", ObservationStatus.SUCCEEDED)
            report = RuleVerifier(workspace_root=root).verify(spec, state, [tests], {"C1": [self._evidence()]})
            self.assertEqual(gate(report, "Final Goal Gate").status, "PASS")

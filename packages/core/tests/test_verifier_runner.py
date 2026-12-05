import tempfile
import unittest
from pathlib import Path

from veritas.contracts import CURRENT_SPEC_VERSION, ActorDecision, Criterion, EvidenceRecord, Observation, ObservationStatus, TaskSpec, VerificationConclusion
from veritas.evidence_validity import EvidenceContext
from veritas.owner_migration import DisposableFixtureScope
from veritas.provider import ScriptedProvider
from veritas.runner import AgentRunner
from veritas.state import RunState
from veritas.store import StateStore
from veritas.tools import ToolRuntime
from veritas.verifier import RuleVerifier


class VerifierRunnerTests(unittest.TestCase):
    def make_spec(self, root: Path) -> TaskSpec:
        return TaskSpec(
            task_id="task-1",
            repo_root=str(root),
            request="read README",
            success_conditions=[Criterion(criterion_id="C1", description="README was read", evidence_method="read_file")],
        )

    def test_verifier_rejects_missing_criterion_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = self.make_spec(root)
            state = RunState(run_id="run-1", task_id=spec.task_id, phase="VERIFYING")
            report = RuleVerifier().verify(spec, state, [], {})
            self.assertEqual(report.conclusion, VerificationConclusion.REPAIR_REQUIRED)

    def test_verifier_passes_when_each_criterion_has_observed_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = self.make_spec(root)
            state = RunState(run_id="run-2", task_id=spec.task_id, phase="VERIFYING")
            observation = Observation(invocation_id="inv-1", tool="read_file", status=ObservationStatus.SUCCEEDED)
            evidence = EvidenceRecord(evidence_id="ev-1", run_id="run-2", source="read_file", locator="file:README.md#hash", artifact_ref="workspace", criterion_id="C1", invocation_id="inv-1", **EvidenceContext.current(CURRENT_SPEC_VERSION).bindings("file:README.md#hash"))
            report = RuleVerifier().verify(spec, state, [observation], {"C1": [evidence]})
            self.assertEqual(report.conclusion, VerificationConclusion.PASS)

    def test_verifier_rejects_file_reference_without_successful_observation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = self.make_spec(root)
            state = RunState(run_id="run-3", task_id=spec.task_id, phase="VERIFYING")
            evidence = EvidenceRecord(evidence_id="ev-3", run_id="run-3", source="read_file", locator="file:README.md", artifact_ref="workspace", criterion_id="C1", invocation_id="missing", **EvidenceContext.current(CURRENT_SPEC_VERSION).bindings("file:README.md"))
            report = RuleVerifier().verify(spec, state, [], {"C1": [evidence]})
            self.assertEqual(report.conclusion, VerificationConclusion.REPAIR_REQUIRED)

    def test_verifier_matches_forbidden_path_patterns(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = self.make_spec(root).model_copy(update={"must_not_modify": ["tests/**"]})
            state = RunState(run_id="run-4", task_id=spec.task_id, phase="VERIFYING", files_touched=["tests/test_app.py"])
            observation = Observation(invocation_id="inv-4", tool="read_file", status=ObservationStatus.SUCCEEDED)
            evidence = EvidenceRecord(evidence_id="ev-4", run_id="run-4", source="read_file", locator="file:README.md", artifact_ref="workspace", criterion_id="C1", invocation_id="inv-4", **EvidenceContext.current(CURRENT_SPEC_VERSION).bindings("file:README.md"))
            report = RuleVerifier().verify(spec, state, [observation], {"C1": [evidence]})
            self.assertEqual(report.conclusion, VerificationConclusion.REPAIR_REQUIRED)

    def test_verifier_rejects_overlap_conflict(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = self.make_spec(root)
            state = RunState(run_id="run-5", task_id=spec.task_id, phase="VERIFYING", overlap_conflicts=["README.md"])
            observation = Observation(invocation_id="inv-5", tool="read_file", status=ObservationStatus.SUCCEEDED)
            evidence = EvidenceRecord(evidence_id="ev-5", run_id="run-5", source="read_file", locator="file:README.md", artifact_ref="workspace", criterion_id="C1", invocation_id="inv-5", **EvidenceContext.current(CURRENT_SPEC_VERSION).bindings("file:README.md"))
            report = RuleVerifier().verify(spec, state, [observation], {"C1": [evidence]})
            self.assertEqual(report.conclusion, VerificationConclusion.REPAIR_REQUIRED)

    def test_verifier_rejects_unbound_evidence_record(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = self.make_spec(root)
            state = RunState(run_id="run-6", task_id=spec.task_id, phase="VERIFYING")
            observation = Observation(invocation_id="inv-6", tool="read_file", status=ObservationStatus.SUCCEEDED)
            evidence = EvidenceRecord(evidence_id="ev-6", run_id="other-run", source="read_file", locator="file:README.md", artifact_ref="workspace", criterion_id="C1", invocation_id="inv-6", **EvidenceContext.current(CURRENT_SPEC_VERSION).bindings("file:README.md"))
            report = RuleVerifier().verify(spec, state, [observation], {"C1": [evidence]})
            self.assertEqual(report.conclusion, VerificationConclusion.REPAIR_REQUIRED)

    def test_verifier_uses_latest_test_observation_after_repair(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = self.make_spec(root).model_copy(update={"verification_plan": [{"check_id": "T1", "criterion_ids": ["C1"], "argv": ["python", "-m", "unittest"]}]})
            state = RunState(run_id="run-7", task_id=spec.task_id, phase="VERIFYING")
            read = Observation(invocation_id="inv-read", tool="read_file", status=ObservationStatus.SUCCEEDED)
            # faithful run_tests observations: the product always records the argv
            # it ran, and the Tests Gate proves command identity from it. The
            # earlier FAILED one is the same check from the previous verification
            # round, so it sits outside the trailing plan window.
            argv = ["python", "-m", "unittest"]
            failed = Observation(
                invocation_id="test-failed",
                tool="run_tests",
                status=ObservationStatus.FAILED,
                data={"results": [{"argv": argv, "status": ObservationStatus.FAILED, "exit_code": 1}]},
            )
            passed = Observation(
                invocation_id="test-passed",
                tool="run_tests",
                status=ObservationStatus.SUCCEEDED,
                data={"results": [{"argv": argv, "status": ObservationStatus.SUCCEEDED, "exit_code": 0}]},
            )
            evidence = EvidenceRecord(evidence_id="ev-7", run_id="run-7", source="read_file", locator="file:README.md", artifact_ref="workspace", criterion_id="C1", invocation_id="inv-read", **EvidenceContext.current(CURRENT_SPEC_VERSION).bindings("file:README.md"))
            report = RuleVerifier().verify(spec, state, [read, failed, passed], {"C1": [evidence]})
            self.assertEqual(report.conclusion, VerificationConclusion.PASS)

    def test_runner_binds_line_style_file_reference_to_observation(self):
        observation = Observation(invocation_id="inv-line", tool="read_file", status=ObservationStatus.SUCCEEDED, evidence_refs=["file:README.md#hash:1-2"])
        state = RunState(run_id="run-line", task_id="task-1")
        bound = AgentRunner._bind_evidence(
            self.make_spec(Path(".")),
            state,
            [observation],
            {"C1": ["file:README.md:1-2"]},
            "artifact:run-line:state-1",
        )
        self.assertEqual(len(bound["C1"]), 1)

    def test_runner_binds_plain_path_reference_to_file_observation(self):
        observation = Observation(invocation_id="inv-plain", tool="read_file", status=ObservationStatus.SUCCEEDED, evidence_refs=["file:app.py#hash:1-3"])
        state = RunState(run_id="run-plain", task_id="task-1")
        bound = AgentRunner._bind_evidence(
            self.make_spec(Path(".")),
            state,
            [observation],
            {"C1": ["app.py"]},
            "artifact:run-plain:state-1",
        )
        self.assertEqual(len(bound["C1"]), 1)

    def test_runner_surfaces_failed_gate_reasons_in_repair_context(self):
        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            spec = self.make_spec(root)
            store = StateStore(root / "runtime.sqlite3")

            class CapturingProvider(ScriptedProvider):
                contexts: list[str] = []

                def decide_response(self, context):
                    CapturingProvider.contexts.append(context)
                    return super().decide_response(context)

            provider = CapturingProvider(
                [
                    ActorDecision(kind="propose_finish", criterion_evidence_refs={"C1": ["inv-none"]}, rationale="premature"),
                    ActorDecision(kind="propose_finish", criterion_evidence_refs={"C1": ["inv-none"]}, rationale="again"),
                ]
            )
            try:
                AgentRunner(
                    provider=fixture_scope.bind_provider(provider),
                    runtime=ToolRuntime(root),
                    store=store,
                    fixture_scope=fixture_scope,
                ).run(spec)
            finally:
                store.close()
            repair_contexts = [item for item in CapturingProvider.contexts if "repair 1:" in item]
            self.assertTrue(repair_contexts)
            self.assertIn("Intent Gate failed", repair_contexts[0])

    def test_runner_only_finishes_after_verifier_pass(self):
        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            (root / "README.md").write_bytes(b"hello\n")
            spec = self.make_spec(root)
            store = StateStore(root / "runtime.sqlite3")
            provider = ScriptedProvider(
                [
                    ActorDecision(kind="tool_call", name="read_file", args={"path": "README.md"}),
                    ActorDecision(kind="propose_finish", criterion_evidence_refs={"C1": ["file:README.md"]}, rationale="read evidence"),
                ]
            )
            try:
                result = AgentRunner(
                    provider=fixture_scope.bind_provider(provider),
                    runtime=ToolRuntime(root),
                    store=store,
                    fixture_scope=fixture_scope,
                ).run(spec)
            finally:
                store.close()
            self.assertEqual(result.terminal_status, "DONE")
            self.assertIsNotNone(result.verification_report_ref)


if __name__ == "__main__":
    unittest.main()

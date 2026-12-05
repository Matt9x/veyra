"""The verifier must never let "no check objected" read as "every check ran".

Background (measured, not hypothetical): across the 48 frozen Phase 0.5 cells the
Typecheck and Lint gates reported NOT_APPLICABLE 38/38 times, because no type
checker or linter is installed in this environment. A PASS conclusion was
therefore being emitted while two checks had, in fact, never executed -- and
nothing in the report said so.

These tests freeze the correction: a check whose capability is missing reports
UNAVAILABLE, the report discloses its coverage, and neither of those changes the
conclusion (a missing tool must not become user-facing friction).
"""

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
    VerificationConclusion,
)
from veritas.evidence_validity import EvidenceContext
from veritas.state import RunState
from veritas.verifier import GATE_UNAVAILABLE, GATE_ORDER, RuleVerifier, _TYPECHECK_CANDIDATES


def gate(report, name: str):
    for item in report.gates:
        if item.gate == name:
            return item
    raise AssertionError(f"gate {name} not present")


class GateCoverageDisclosureTests(unittest.TestCase):
    def build(self, root: Path, changed: list[str]):
        (root / "app.py").write_text("def value():\n    return 1\n", encoding="utf-8")
        spec = TaskSpec(
            task_id="task-coverage",
            repo_root=str(root),
            request="change app.py",
            success_conditions=[
                Criterion(criterion_id="C1", description="behaviour is correct", evidence_method="apply_patch")
            ],
            # This fixture mutates, and since the P0 generic false-done closure
            # any mutating run needs a semantic anchor regardless of what
            # `expects_artifact_change` says. The anchor is a content fact about
            # the artifact, so the coverage behaviour under test is unaffected.
            intent_assertions=[
                IntentAssertion(
                    assertion_id="a-value-symbol",
                    criterion_ids=["C1"],
                    kind="required_symbol",
                    params={"path": "app.py", "symbol": "value", "symbol_kind": "function"},
                )
            ],
        )
        state = RunState(run_id="run-coverage", task_id="task-coverage", current_goal="change app.py")
        state.start()
        state.files_touched = list(changed)
        state.veritas_files = list(changed)
        observation = Observation(
            invocation_id="inv-1",
            tool="apply_patch",
            status=ObservationStatus.SUCCEEDED,
            data={"path": "app.py", "changed": True},
        )
        records = [
            EvidenceRecord(
                evidence_id="ev-1",
                run_id="run-coverage",
                source="apply_patch",
                locator="patch:app.py",
                artifact_ref="workspace",
                criterion_id="C1",
                invocation_id="inv-1",
                **EvidenceContext.current(CURRENT_SPEC_VERSION).bindings("patch:app.py"),
            )
        ]
        return spec, state, [observation], {"C1": records}

    def test_missing_checker_is_disclosed_as_unavailable_not_not_applicable(self):
        """No type checker is installed here, so the check must say so."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec, state, observations, evidence = self.build(root, ["app.py"])
            verifier = RuleVerifier(workspace_root=root)
            report = verifier.verify(spec, state, observations, evidence)

            typecheck = gate(report, "Typecheck Gate")
            if verifier._resolve_checker(_TYPECHECK_CANDIDATES) is None:
                self.assertEqual(typecheck.status, GATE_UNAVAILABLE)
                self.assertIn("Typecheck Gate", report.coverage.unavailable_checks)
                self.assertGreaterEqual(report.coverage.gates_unavailable, 1)
                # Disclosure must not travel through `warnings`: warnings feed the
                # conclusion (PASS -> PASS_WITH_WARNINGS), and runner.py accepts
                # only PASS as completion. Routing disclosure through warnings
                # would silently convert every native DONE into BLOCKED on any
                # machine without a type checker.
                self.assertFalse(
                    any("coverage" in warning for warning in report.warnings),
                    "coverage must be disclosed structurally, never via warnings",
                )
            else:  # pragma: no cover - only on a machine that has a type checker
                self.assertIn(typecheck.status, {"PASS", "FAIL", "UNKNOWN"})

    def test_coverage_never_weakens_the_conclusion(self):
        """UNAVAILABLE is non-blocking: a missing tool must not become friction."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec, state, observations, evidence = self.build(root, ["app.py", "b.py"])
            (root / "b.py").write_text("value = 1\n", encoding="utf-8")
            report = RuleVerifier(workspace_root=root).verify(spec, state, observations, evidence)

            self.assertNotIn("Typecheck Gate", report.blocking_items)
            self.assertNotIn("Lint Gate", report.blocking_items)
            self.assertIn(
                report.conclusion,
                {VerificationConclusion.PASS, VerificationConclusion.PASS_WITH_WARNINGS},
            )

    def test_coverage_accounts_for_every_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec, state, observations, evidence = self.build(root, ["app.py"])
            report = RuleVerifier(workspace_root=root).verify(spec, state, observations, evidence)

            self.assertIsNotNone(report.coverage)
            self.assertEqual(report.coverage.gates_evaluated, len(GATE_ORDER))
            counted = (
                report.coverage.gates_passed
                + report.coverage.gates_failed
                + report.coverage.gates_not_applicable
                + report.coverage.gates_unavailable
                + report.coverage.gates_unknown
            )
            self.assertEqual(counted, report.coverage.gates_evaluated)

    def test_no_gate_can_be_silently_absent(self):
        """A spec with no verification plan must still account for the Tests Gate."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec, state, observations, evidence = self.build(root, ["app.py"])
            report = RuleVerifier(workspace_root=root).verify(spec, state, observations, evidence)
            reported = {gate.gate for gate in report.gates}
            self.assertEqual(reported, set(GATE_ORDER))
            self.assertEqual(gate(report, "Tests Gate").status, "NOT_APPLICABLE")

    def test_unavailable_is_distinct_from_not_applicable(self):
        """A gate with nothing to check stays NOT_APPLICABLE, not UNAVAILABLE."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "notes.txt").write_text("no python here\n", encoding="utf-8")
            spec = TaskSpec(
                task_id="task-nonpy",
                repo_root=str(root),
                request="nothing to check",
                success_conditions=[
                    Criterion(criterion_id="C1", description="d", evidence_method="apply_patch")
                ],
            )
            state = RunState(run_id="run-nonpy", task_id="task-nonpy", current_goal="nothing")
            state.start()
            state.files_touched = ["notes.txt"]
            state.veritas_files = ["notes.txt"]
            observation = Observation(
                invocation_id="inv-1",
                tool="apply_patch",
                status=ObservationStatus.SUCCEEDED,
                data={"path": "notes.txt"},
            )
            evidence = {
                "C1": [
                    EvidenceRecord(
                        evidence_id="ev-1",
                        run_id="run-nonpy",
                        source="apply_patch",
                        locator="patch:notes.txt",
                        artifact_ref="workspace",
                        criterion_id="C1",
                        invocation_id="inv-1",
                        **EvidenceContext.current(CURRENT_SPEC_VERSION).bindings("patch:notes.txt"),
                    )
                ]
            }
            report = RuleVerifier(workspace_root=root).verify(spec, state, [observation], evidence)
            self.assertEqual(gate(report, "Syntax Gate").status, "NOT_APPLICABLE")
            self.assertNotIn("Syntax Gate", report.coverage.unavailable_checks)


if __name__ == "__main__":
    unittest.main()

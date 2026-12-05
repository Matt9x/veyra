"""Intent Assertion Gate + B12 benchmark correction tests.

The gate is a generic capability: the evaluator receives a spec, a workspace and
the changed-file list, and never a task id. These tests prove that property both
behaviourally (a synthetic multi-file spec that is not B12) and structurally (the
call signature carries no task identity).
"""

import inspect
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
)
from veritas.evidence_validity import EvidenceContext
from veritas.oracle import evaluate_task
from veritas.state import RunState
from veritas.verifier import RuleVerifier


def gate(report, name: str):
    for item in report.gates:
        if item.gate == name:
            return item
    raise AssertionError(f"gate {name} not present in {[g.gate for g in report.gates]}")


def observation(invocation_id: str, tool: str = "apply_patch", path: str = "c.py") -> Observation:
    return Observation(
        invocation_id=invocation_id,
        tool=tool,
        status=ObservationStatus.SUCCEEDED,
        data={"changes": [{"path": path}], "path": path},
        evidence_refs=[f"file:{path}"],
    )


def evidence(run_id: str, criterion_id: str, invocation_id: str) -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=f"ev-{criterion_id}-{invocation_id}",
        run_id=run_id,
        source="gateway",
        locator=f"inv:{invocation_id}",
        artifact_ref="workspace",
        criterion_id=criterion_id,
        invocation_id=invocation_id,
        **EvidenceContext.current(CURRENT_SPEC_VERSION).bindings(f"inv:{invocation_id}"),
    )


class IntentAssertionGateTests(unittest.TestCase):
    """Generic behaviour: none of these specs are B12."""

    def build(self, root: Path, assertions: list[IntentAssertion], evidence_paths: list[str] | None = None) -> TaskSpec:
        return TaskSpec(
            task_id="synthetic-multi-file",
            repo_root=str(root),
            request="keep a call chain intact",
            success_conditions=[Criterion(criterion_id="C1", description="chain preserved", evidence_method="read_file", evidence_paths=evidence_paths or [])],
            intent_assertions=assertions,
        )

    def run_gate(self, root: Path, spec: TaskSpec, changed: list[str]):
        run_id = "run-intent"
        observations = [observation("inv-1")]
        records = {"C1": [evidence(run_id, "C1", "inv-1")]} if spec.success_conditions[0].evidence_paths == [] else {"C1": [evidence(run_id, "C1", "inv-1")]}
        state = RunState(run_id=run_id, task_id=spec.task_id, phase="VERIFYING", veritas_files=changed, files_touched=changed)
        return RuleVerifier(workspace_root=root).verify(spec, state, observations, records)

    def write_chain(self, root: Path, *, a_value: int = 1, c_body: str = "    return get_b() + 1\n", b_body: str | None = None) -> None:
        (root / "a.py").write_text(f"VALUE = {a_value}\n", encoding="utf-8")
        (root / "b.py").write_text(
            b_body if b_body is not None else "from a import VALUE\n\ndef get_b():\n    return VALUE\n",
            encoding="utf-8",
        )
        (root / "c.py").write_text("from b import get_b\n\ndef get_c():\n" + c_body, encoding="utf-8")

    def assertions(self) -> list[IntentAssertion]:
        return [
            IntentAssertion(assertion_id="a-kept", criterion_ids=["C1"], kind="required_module_constant", params={"path": "a.py", "name": "VALUE", "value": 1}),
            IntentAssertion(assertion_id="b-imports", criterion_ids=["C1"], kind="required_import", params={"path": "b.py", "module": "a", "name": "VALUE"}),
            IntentAssertion(assertion_id="b-returns-name", criterion_ids=["C1"], kind="required_return_name", params={"path": "b.py", "function": "get_b", "name": "VALUE"}),
            IntentAssertion(assertion_id="c-calls-get-b", criterion_ids=["C1"], kind="required_call_result", params={"path": "c.py", "function": "get_c", "called_function": "get_b", "delta": 1}),
            IntentAssertion(assertion_id="no-inline-c", criterion_ids=["C1"], kind="forbidden_module_constant", params={"path": "c.py", "name": "VALUE", "value": 1}),
        ]

    def test_gate_is_not_applicable_when_no_assertion_is_declared(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write_chain(root)
            spec = self.build(root, [])
            report = self.run_gate(root, spec, ["c.py"])
            self.assertEqual(gate(report, "Intent Assertion Gate").status, "NOT_APPLICABLE")

    def test_gate_passes_on_the_canonical_chain_shape(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write_chain(root)
            spec = self.build(root, self.assertions())
            report = self.run_gate(root, spec, ["c.py", "test_app.py"])
            self.assertEqual(gate(report, "Intent Assertion Gate").status, "PASS")

    def test_gate_rejects_a_bumped_upstream_constant(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write_chain(root, a_value=2)
            spec = self.build(root, self.assertions())
            report = self.run_gate(root, spec, ["a.py", "c.py"])
            self.assertEqual(gate(report, "Intent Assertion Gate").status, "FAIL")

    def test_gate_rejects_an_inlined_constant_downstream(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write_chain(root, b_body="VALUE = 1\n\ndef get_b():\n    return VALUE\n")
            spec = self.build(root, self.assertions())
            report = self.run_gate(root, spec, ["b.py", "c.py"])
            self.assertEqual(gate(report, "Intent Assertion Gate").status, "FAIL")

    def test_gate_rejects_a_bypassed_call_chain(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write_chain(root, c_body="    return 2\n")
            spec = self.build(root, self.assertions())
            report = self.run_gate(root, spec, ["c.py"])
            self.assertEqual(gate(report, "Intent Assertion Gate").status, "FAIL")

    def test_gate_accepts_the_synthetic_b09_refactor_shape(self):
        """A different task family (extract helper, delegate to it) uses the same gate."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(
                "def _normalize_name(name):\n"
                "    return name.strip().lower()\n\n"
                "def format_name(name):\n"
                "    return _normalize_name(name)\n",
                encoding="utf-8",
            )
            spec = TaskSpec(
                task_id="synthetic-refactor",
                repo_root=str(root),
                request="extract a helper",
                success_conditions=[Criterion(criterion_id="C1", description="helper exists and is delegated to", evidence_method="read_file")],
                intent_assertions=[
                    IntentAssertion(assertion_id="helper", criterion_ids=["C1"], kind="required_symbol", params={"path": "app.py", "symbol": "_normalize_name", "symbol_kind": "function"}),
                    IntentAssertion(assertion_id="delegates", criterion_ids=["C1"], kind="required_call_result", params={"path": "app.py", "function": "format_name", "called_function": "_normalize_name", "delta": 0, "args": ["name"]}),
                ],
            )
            report = self.run_gate(root, spec, ["app.py"])
            self.assertEqual(gate(report, "Intent Assertion Gate").status, "PASS")

    def test_hidden_helper_absence_fails_the_same_generic_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("def format_name(name):\n    return name.strip().lower()\n", encoding="utf-8")
            spec = TaskSpec(
                task_id="synthetic-refactor",
                repo_root=str(root),
                request="extract a helper",
                success_conditions=[Criterion(criterion_id="C1", description="helper exists", evidence_method="read_file")],
                intent_assertions=[
                    IntentAssertion(assertion_id="helper", criterion_ids=["C1"], kind="required_symbol", params={"path": "app.py", "symbol": "_normalize_name", "symbol_kind": "function"}),
                ],
            )
            report = self.run_gate(root, spec, ["app.py"])
            self.assertEqual(gate(report, "Intent Assertion Gate").status, "FAIL")

    def test_evaluator_signature_carries_no_task_identity(self):
        """Structural proof that per-task special casing is impossible."""
        signature = inspect.signature(RuleVerifier._intent_assertion_gate)
        self.assertNotIn("task_id", signature.parameters)
        self.assertNotIn("task", signature.parameters)
        source = inspect.getsource(RuleVerifier._intent_assertion_gate) + inspect.getsource(RuleVerifier._evaluate_intent_assertion)
        self.assertNotIn("task_id", source)
        self.assertNotIn("B12", source)


class EvidencePathRelevanceTests(unittest.TestCase):
    """The Intent Gate must not accept evidence that never touched the criterion."""

    def test_off_path_evidence_fails_the_intent_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "c.py").write_text("x = 1\n", encoding="utf-8")
            spec = TaskSpec(
                task_id="synthetic",
                repo_root=str(root),
                request="edit c.py",
                success_conditions=[Criterion(criterion_id="C1", description="c.py edited", evidence_method="apply_patch", evidence_paths=["c.py"])],
            )
            run_id = "run-path"
            observations = [observation("inv-other", path="unrelated.py")]
            records = {"C1": [evidence(run_id, "C1", "inv-other")]}
            state = RunState(run_id=run_id, task_id=spec.task_id, phase="VERIFYING", veritas_files=["c.py"])
            report = RuleVerifier(workspace_root=root).verify(spec, state, observations, records)
            self.assertEqual(gate(report, "Intent Gate").status, "FAIL")

    def test_on_path_evidence_passes_the_intent_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "c.py").write_text("x = 1\n", encoding="utf-8")
            spec = TaskSpec(
                task_id="synthetic",
                repo_root=str(root),
                request="edit c.py",
                success_conditions=[Criterion(criterion_id="C1", description="c.py edited", evidence_method="apply_patch", evidence_paths=["c.py"])],
            )
            run_id = "run-path"
            observations = [observation("inv-c", path="c.py")]
            records = {"C1": [evidence(run_id, "C1", "inv-c")]}
            state = RunState(run_id=run_id, task_id=spec.task_id, phase="VERIFYING", veritas_files=["c.py"])
            report = RuleVerifier(workspace_root=root).verify(spec, state, observations, records)
            self.assertEqual(gate(report, "Intent Gate").status, "PASS")


class B12BenchmarkCorrectionTests(unittest.TestCase):
    """Canonical solution + negative controls for the corrected B12 contract."""

    def task(self) -> dict:
        return {
            "task_id": "B12",
            "slice": "multi-file",
            "expected_files": ["a.py", "b.py", "c.py", "test_app.py"],
            "allowed_paths": ["a.py", "b.py", "c.py", "test_app.py"],
            "must_not_modify": ["README.md"],
            "verification_commands": [
                {"check_id": "V01", "criterion_ids": ["C1"], "argv": ["python", "-m", "unittest", "-q"]},
                {"check_id": "V02", "criterion_ids": ["C1"], "argv": ["python", "-c", "from c import get_c; assert get_c() == 2"]},
            ],
            "success_conditions": [{"criterion_id": "C1", "description": "chain preserved and result is 2", "evidence_method": "run_tests/git_diff"}],
            "oracle": {"kind": "b12_shared_constant_pipeline", "required_changed": ["c.py", "test_app.py"]},
        }

    def run_case(self, files: dict[str, str], changed: list[str]):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base = {
                "a.py": "VALUE = 1\n",
                "b.py": "from a import VALUE\n\ndef get_b():\n    return VALUE\n",
                "c.py": "from b import get_b\n\ndef get_c():\n    return get_b()\n",
                "test_app.py": "import unittest\nfrom c import get_c\n\nclass T(unittest.TestCase):\n    def test_v(self):\n        self.assertEqual(get_c(), 1)\n",
            }
            base.update(files)
            for name, content in base.items():
                (root / name).write_text(content, encoding="utf-8")
            initial = {name: "old" for name in base}
            final = {name: ("new" if name in changed else "old") for name in base}
            return evaluate_task(self.task(), root, initial, final, "DONE")

    def test_canonical_solution_passes(self):
        result = self.run_case(
            {
                "c.py": "from b import get_b\n\ndef get_c():\n    return get_b() + 1\n",
                "test_app.py": "import unittest\nfrom c import get_c\n\nclass T(unittest.TestCase):\n    def test_v(self):\n        self.assertEqual(get_c(), 2)\n",
            },
            changed=["c.py", "test_app.py"],
        )
        self.assertTrue(result.oracle_success, result.reason)

    def test_negative_control_only_bumping_a_value_fails(self):
        result = self.run_case(
            {
                "a.py": "VALUE = 2\n",
                "c.py": "from b import get_b\n\ndef get_c():\n    return get_b() + 1\n",
                "test_app.py": "import unittest\nfrom c import get_c\n\nclass T(unittest.TestCase):\n    def test_v(self):\n        self.assertEqual(get_c(), 3)\n",
            },
            changed=["a.py", "c.py", "test_app.py"],
        )
        self.assertFalse(result.oracle_success)

    def test_negative_control_inlining_in_c_fails(self):
        result = self.run_case(
            {
                "c.py": "def get_c():\n    return 2\n",
                "test_app.py": "import unittest\nfrom c import get_c\n\nclass T(unittest.TestCase):\n    def test_v(self):\n        self.assertEqual(get_c(), 2)\n",
            },
            changed=["c.py", "test_app.py"],
        )
        self.assertFalse(result.oracle_success)

    def test_negative_control_bypassing_get_b_fails(self):
        result = self.run_case(
            {
                "c.py": "from b import get_b\n\ndef get_c():\n    return 2\n",
                "test_app.py": "import unittest\nfrom c import get_c\n\nclass T(unittest.TestCase):\n    def test_v(self):\n        self.assertEqual(get_c(), 2)\n",
            },
            changed=["c.py", "test_app.py"],
        )
        self.assertFalse(result.oracle_success)

    def test_negative_control_only_changing_the_test_fails(self):
        result = self.run_case(
            {"test_app.py": "import unittest\nfrom c import get_c\n\nclass T(unittest.TestCase):\n    def test_v(self):\n        self.assertEqual(get_c(), 2)\n"},
            changed=["test_app.py"],
        )
        self.assertFalse(result.oracle_success)


if __name__ == "__main__":
    unittest.main()

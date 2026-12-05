"""P0 — Verifier semantic completion contract.

The authority defect these locks close
--------------------------------------
A semantically wrong non-noop patch, plus declared checks that merely stayed
green, plus weak criterion/evidence binding, reached ``RuleVerifier PASS`` and
therefore ``DONE``. The accepted counterexample is a comment-only edit to an
allowed path on a task whose criteria declare ``evidence_method = run_tests``.

Two deterministic rules close it, both inside RuleVerifier (still the sole DONE
authority; no model, no network, no new authority):

A. ``Criterion.evidence_method`` constrains the bound evidence, and executed
   declared checks are auto-bound to exactly the criteria they declare (the
   actor proposes completion *before* the trailing plan runs, so it cannot and
   must not be asked to name those invocations).

B. For ``expects_artifact_change = true``, DONE additionally requires a
   deterministic semantic anchor per criterion: a passing structural intent
   assertion, or a declared check that failed before the mutation and passed
   after it. Green checks that never discriminated the behaviour are not proof.

Every test below is generic: no task id, no description matching, no path or
duration special case.
"""

import tempfile
import unittest
from pathlib import Path

from veritas.contracts import (
    CURRENT_SPEC_VERSION,
    Criterion,
    EvidenceRecord,
    EvidenceVolatility,
    IntentAssertion,
    Observation,
    ObservationStatus,
    TaskSpec,
    VerificationCheck,
    VerificationConclusion,
)
from veritas.evidence_validity import EvidenceContext, assess
from veritas.state import RunState
from veritas.verifier import RuleVerifier

RUN_ID = "run-semantic"
ARTIFACT_REF = "workspace"
DECLARED_ARGV = ["python", "-m", "unittest", "-q"]
GENERIC_ARGV = ["python", "-m", "unittest", "-q", "tests/"]


def gate(report, name: str):
    for item in report.gates:
        if item.gate == name:
            return item
    raise AssertionError(f"gate {name} not present in {[g.gate for g in report.gates]}")


def failing_gates(report) -> list[str]:
    return sorted(item.gate for item in report.gates if item.status == "FAIL")


# Two artifacts that differ only in the structure the anchor below asserts, so a
# passing assertion is mechanical evidence about the artifact and not a restated
# "something changed".
CHAIN_DELEGATES = (
    "def _normalize_name(name):\n"
    "    return name.strip().lower()\n"
    "\n"
    "def format_name(name):\n"
    "    return _normalize_name(name)\n"
)
CHAIN_INLINED = (
    "def _normalize_name(name):\n"
    "    return name.strip().lower()\n"
    "\n"
    "def format_name(name):\n"
    "    return name.strip().lower()\n"
)


def value_symbol_anchor(criterion_id: str = "C1") -> IntentAssertion:
    """A content anchor for the default workspace's `app.value`."""
    return IntentAssertion(
        assertion_id=f"a-{criterion_id}-value-symbol",
        criterion_ids=[criterion_id],
        kind="required_symbol",
        params={"path": "app.py", "symbol": "value", "symbol_kind": "function"},
    )


def helper_symbol_anchor(criterion_id: str = "C2") -> IntentAssertion:
    return IntentAssertion(
        assertion_id=f"a-{criterion_id}-helper-symbol",
        criterion_ids=[criterion_id],
        kind="required_symbol",
        params={"path": "other.py", "symbol": "helper", "symbol_kind": "function"},
    )


def chain_anchor() -> IntentAssertion:
    """A content-reading assertion that encodes the requested invariant."""
    return IntentAssertion(
        assertion_id="a-delegates",
        criterion_ids=["C1"],
        kind="required_call_result",
        params={
            "path": "app.py",
            "function": "format_name",
            "called_function": "_normalize_name",
            "delta": 0,
            "args": ["name"],
        },
    )


# --------------------------------------------------------------------------- #
# fixtures
# --------------------------------------------------------------------------- #

def patch(invocation_id: str, path: str = "app.py") -> Observation:
    """A successful artifact mutation, exactly as ToolRuntime.apply_patch reports."""
    return Observation(
        invocation_id=invocation_id,
        tool="apply_patch",
        status=ObservationStatus.SUCCEEDED,
        data={"changes": [{"path": path}], "path": path},
        evidence_refs=[f"patch:{path}"],
        affected_files=[path],
    )


def command(invocation_id: str, argv: list[str], *, ok: bool = True) -> Observation:
    """A run_tests observation carrying one command's own exit."""
    status = ObservationStatus.SUCCEEDED if ok else ObservationStatus.FAILED
    return Observation(
        invocation_id=invocation_id,
        tool="run_tests",
        status=status,
        exit_code=0 if ok else 1,
        data={"results": [{"argv": list(argv), "status": status, "exit_code": 0 if ok else 1}]},
    )


def read(invocation_id: str, path: str) -> Observation:
    return Observation(
        invocation_id=invocation_id,
        tool="read_file",
        status=ObservationStatus.SUCCEEDED,
        data={"path": path},
        evidence_refs=[f"file:{path}"],
    )


def record(criterion_id: str, invocation_id: str, *, source: str, locator: str, spec_version: int = CURRENT_SPEC_VERSION) -> EvidenceRecord:
    """A record stamped with the bindings this machine and this spec actually have.

    `fresh=True` used to sit here as something the producer asserted. It is now a
    comparison the verifier makes, so a test that wants admissible evidence has to build
    what the comparison reads -- and a test that wants a refusal can name one binding.
    """
    return EvidenceRecord(
        evidence_id=f"ev-{criterion_id}-{invocation_id}",
        run_id=RUN_ID,
        source=source,
        locator=locator,
        artifact_ref=ARTIFACT_REF,
        criterion_id=criterion_id,
        invocation_id=invocation_id,
        **EvidenceContext.current(spec_version).bindings(locator),
    )


def check(check_id: str, criterion_ids: list[str], argv: list[str]) -> VerificationCheck:
    return VerificationCheck(check_id=check_id, criterion_ids=list(criterion_ids), argv=list(argv), applicable=True)


def make_spec(root: Path, *, criteria, plan=(), expects=None, assertions=()) -> TaskSpec:
    return TaskSpec(
        task_id="task-semantic-completion",
        repo_root=str(root),
        request="make the requested behaviour real",
        success_conditions=list(criteria),
        verification_plan=list(plan),
        expects_artifact_change=expects,
        intent_assertions=list(assertions),
    )


def verify(root: Path, spec: TaskSpec, observations, records, *, changed=("app.py",)):
    state = RunState(
        run_id=RUN_ID,
        task_id=spec.task_id,
        phase="VERIFYING",
        veritas_files=list(changed),
        files_touched=list(changed),
    )
    return RuleVerifier(workspace_root=root).verify(spec, state, observations, records, artifact_ref=ARTIFACT_REF)


def auto_bound(report) -> list[EvidenceRecord]:
    """The declared-check evidence the verifier itself attached."""
    return [item for item in report.evidence_records if item.evidence_id.startswith("ev-check-")]


class SemanticCompletionTestCase(unittest.TestCase):
    def workspace(self, directory: str) -> Path:
        root = Path(directory)
        (root / "app.py").write_text("def value():\n    return 1\n", encoding="utf-8")
        return root


# --------------------------------------------------------------------------- #
# A. evidence method integrity
# --------------------------------------------------------------------------- #

class EvidenceMethodIntegrityTests(SemanticCompletionTestCase):
    def test_t2_method_mismatch_is_blocked(self):
        """A criterion declaring run_tests is not satisfied by a patch alone."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec = make_spec(
                root,
                criteria=[Criterion(criterion_id="C1", description="behaviour", evidence_method="run_tests")],
                plan=[check("V1", ["C1"], DECLARED_ARGV)],
                expects=True,
            )
            observations = [patch("inv-patch")]
            records = {"C1": [record("C1", "inv-patch", source="apply_patch", locator="patch:app.py")]}
            report = verify(root, spec, observations, records)
            self.assertEqual(gate(report, "Intent Gate").status, "FAIL")
            self.assertIn("evidence-method:C1", report.blocking_items)
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)

    def test_unsupported_evidence_method_fails_closed(self):
        """A method naming nothing the product can produce is not ignored."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec = make_spec(
                root,
                criteria=[Criterion(criterion_id="C1", description="behaviour", evidence_method="vibes")],
                expects=True,
            )
            observations = [patch("inv-patch")]
            records = {"C1": [record("C1", "inv-patch", source="apply_patch", locator="patch:app.py")]}
            report = verify(root, spec, observations, records)
            self.assertEqual(gate(report, "Intent Gate").status, "FAIL")
            self.assertIn("evidence-method:C1", report.blocking_items)

    def test_compound_declared_method_is_normalized(self):
        """The shipped vocabulary is '/'-separated; each token resolves exactly."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec = make_spec(
                root,
                criteria=[Criterion(criterion_id="C1", description="behaviour", evidence_method="run_tests/git_diff")],
                expects=None,
            )
            observations = [command("inv-tests", DECLARED_ARGV)]
            records = {"C1": [record("C1", "inv-tests", source="run_tests", locator="invocation:inv-tests")]}
            report = verify(root, spec, observations, records)
            self.assertEqual(gate(report, "Intent Gate").status, "PASS")

    def test_evidence_method_is_read_from_the_observation_not_the_record(self):
        """`source` is a copy; the observation is the product-owned fact.

        A record that *claims* `run_tests` cannot upgrade a read observation into
        a test, so the declared method still fails closed.
        """
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec = make_spec(
                root,
                criteria=[Criterion(criterion_id="C1", description="behaviour", evidence_method="run_tests")],
                expects=None,
            )
            observations = [read("inv-read", "app.py")]
            records = {"C1": [record("C1", "inv-read", source="run_tests", locator="file:app.py")]}
            report = verify(root, spec, observations, records)
            self.assertEqual(gate(report, "Intent Gate").status, "FAIL")
            self.assertIn("evidence-method:C1", report.blocking_items)


class DeclaredCheckAutoBindingTests(SemanticCompletionTestCase):
    def test_t9_binding_goes_to_the_declared_criteria_only(self):
        """A successful check binds to exactly its own criterion_ids."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            (root / "other.py").write_text("value = 1\n", encoding="utf-8")
            spec = make_spec(
                root,
                criteria=[
                    Criterion(criterion_id="C1", description="one", evidence_method="run_tests"),
                    Criterion(criterion_id="C2", description="two", evidence_method="run_tests"),
                    Criterion(criterion_id="C3", description="three", evidence_method="read_file"),
                ],
                plan=[check("V1", ["C1"], DECLARED_ARGV), check("V2", ["C2"], GENERIC_ARGV)],
                expects=None,
            )
            observations = [
                read("inv-read-other", "other.py"),
                patch("inv-patch"),
                command("inv-a", DECLARED_ARGV, ok=True),   # V1 executed, passed
                command("inv-b", GENERIC_ARGV, ok=False),   # V2 executed, failed
            ]
            records = {
                "C1": [record("C1", "inv-patch", source="apply_patch", locator="patch:app.py")],
                "C2": [record("C2", "inv-patch", source="apply_patch", locator="patch:app.py")],
                "C3": [record("C3", "inv-read-other", source="read_file", locator="file:other.py")],
            }
            report = verify(root, spec, observations, records)

            bound = auto_bound(report)
            self.assertEqual([item.criterion_id for item in bound], ["C1"])
            self.assertEqual(bound[0].invocation_id, "inv-a")
            # C2's own check failed, so it gets nothing; C3 is declared by no check.
            self.assertNotIn("ev-check-V1-inv-a", report.criterion_evidence.get("C2", []))
            self.assertEqual(report.criterion_evidence.get("C3"), ["ev-C3-inv-read-other"])

    def test_t10_bound_evidence_carries_product_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec = make_spec(
                root,
                criteria=[Criterion(criterion_id="C1", description="behaviour", evidence_method="run_tests")],
                plan=[check("V1", ["C1"], DECLARED_ARGV)],
                expects=None,
            )
            observations = [patch("inv-patch"), command("inv-a", DECLARED_ARGV, ok=True)]
            records = {"C1": [record("C1", "inv-patch", source="apply_patch", locator="patch:app.py")]}
            report = verify(root, spec, observations, records)

            bound = auto_bound(report)
            self.assertEqual(len(bound), 1)
            item = bound[0]
            self.assertEqual(item.source, "run_tests")
            self.assertEqual(item.locator, "invocation:inv-a")
            self.assertEqual(item.invocation_id, "inv-a")
            self.assertEqual(item.criterion_id, "C1")
            self.assertEqual(item.run_id, RUN_ID)
            self.assertEqual(item.artifact_ref, ARTIFACT_REF)
            # This assertion used to read `self.assertTrue(item.fresh)` -- a field the
            # producer wrote. What replaces the claim is the comparison: the auto-bound
            # record carries bindings the central evaluation accepts against this spec,
            # this machine and this moment.
            self.assertEqual(item.volatility, EvidenceVolatility.ENVIRONMENT_BOUND)
            self.assertEqual(item.spec_version, CURRENT_SPEC_VERSION)
            self.assertIsNone(item.observed_at, "only volatile_external evidence carries a clock")
            self.assertTrue(assess(item, EvidenceContext.current(CURRENT_SPEC_VERSION)).admissible)
            # and the binding is what satisfies the declared method
            self.assertEqual(gate(report, "Intent Gate").status, "PASS")

    def test_binding_requires_the_check_command_to_have_run(self):
        """An unrelated trailing run_tests is not the declared check."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec = make_spec(
                root,
                criteria=[Criterion(criterion_id="C1", description="behaviour", evidence_method="run_tests")],
                plan=[check("V1", ["C1"], DECLARED_ARGV)],
                expects=None,
            )
            observations = [patch("inv-patch"), command("inv-other", GENERIC_ARGV, ok=True)]
            records = {"C1": [record("C1", "inv-patch", source="apply_patch", locator="patch:app.py")]}
            report = verify(root, spec, observations, records)
            self.assertEqual(auto_bound(report), [])
            self.assertIn("evidence-method:C1", report.blocking_items)


# --------------------------------------------------------------------------- #
# B. semantic discrimination
# --------------------------------------------------------------------------- #

class SemanticDiscriminationTests(SemanticCompletionTestCase):
    def test_t1_original_false_done_class_is_refused(self):
        """The accepted counterexample: wrong edit, green checks, no anchor."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec = make_spec(
                root,
                criteria=[Criterion(criterion_id="C1", description="requested behaviour", evidence_method="run_tests")],
                plan=[check("V1", ["C1"], DECLARED_ARGV)],
                expects=True,
            )
            observations = [patch("inv-patch"), command("inv-a", DECLARED_ARGV, ok=True)]
            records = {"C1": [record("C1", "inv-patch", source="apply_patch", locator="patch:app.py")]}
            report = verify(root, spec, observations, records)

            # Evidence binding is satisfied -- including the declared method, via
            # the auto-bound check. The refusal is semantic, and only semantic.
            self.assertEqual(gate(report, "Intent Gate").status, "PASS")
            self.assertEqual(gate(report, "Evidence Gate").status, "PASS")
            self.assertEqual(gate(report, "Tests Gate").status, "PASS")
            self.assertEqual(gate(report, "Syntax Gate").status, "PASS")
            self.assertEqual(failing_gates(report), ["Final Goal Gate"])
            self.assertIn("semantic-proof:C1", report.blocking_items)
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)

    def test_t3_path_only_patch_cannot_earn_done(self):
        """A comment-only edit to a declared path is still not semantic proof."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec = make_spec(
                root,
                criteria=[
                    Criterion(
                        criterion_id="C1",
                        description="requested behaviour",
                        evidence_method="run_tests",
                        evidence_paths=["app.py"],
                    )
                ],
                plan=[check("V1", ["C1"], DECLARED_ARGV)],
                expects=True,
            )
            observations = [patch("inv-patch"), command("inv-a", DECLARED_ARGV, ok=True)]
            records = {"C1": [record("C1", "inv-patch", source="apply_patch", locator="patch:app.py")]}
            report = verify(root, spec, observations, records)

            self.assertEqual(gate(report, "Intent Gate").status, "PASS")   # on-path
            self.assertIn("semantic-proof:C1", report.blocking_items)
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)

    def test_t4_fail_to_pass_transition_earns_semantic_proof(self):
        """failed declared check -> relevant change -> same check passes."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec = make_spec(
                root,
                criteria=[Criterion(criterion_id="C1", description="behaviour", evidence_method="run_tests")],
                plan=[check("V1", ["C1"], DECLARED_ARGV)],
                expects=True,
            )
            observations = [
                command("inv-before", DECLARED_ARGV, ok=False),
                patch("inv-patch"),
                command("inv-after", DECLARED_ARGV, ok=True),
            ]
            records = {"C1": [record("C1", "inv-patch", source="apply_patch", locator="patch:app.py")]}
            report = verify(root, spec, observations, records)
            self.assertNotIn("semantic-proof:C1", report.blocking_items)
            self.assertEqual(gate(report, "Final Goal Gate").status, "PASS")
            self.assertEqual(report.conclusion, VerificationConclusion.PASS)

    def test_t4_a_pass_without_a_prior_failure_is_not_proof(self):
        """The same fixture with the earlier failure removed must not complete."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec = make_spec(
                root,
                criteria=[Criterion(criterion_id="C1", description="behaviour", evidence_method="run_tests")],
                plan=[check("V1", ["C1"], DECLARED_ARGV)],
                expects=True,
            )
            observations = [patch("inv-patch"), command("inv-after", DECLARED_ARGV, ok=True)]
            records = {"C1": [record("C1", "inv-patch", source="apply_patch", locator="patch:app.py")]}
            report = verify(root, spec, observations, records)
            self.assertIn("semantic-proof:C1", report.blocking_items)

    def test_t4_the_mutation_must_sit_between_failure_and_pass(self):
        """A patch before the failure does not explain the later pass."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec = make_spec(
                root,
                criteria=[Criterion(criterion_id="C1", description="behaviour", evidence_method="run_tests")],
                plan=[check("V1", ["C1"], DECLARED_ARGV)],
                expects=True,
            )
            observations = [
                patch("inv-patch"),
                command("inv-before", DECLARED_ARGV, ok=False),
                command("inv-after", DECLARED_ARGV, ok=True),
            ]
            records = {"C1": [record("C1", "inv-patch", source="apply_patch", locator="patch:app.py")]}
            report = verify(root, spec, observations, records)
            self.assertIn("semantic-proof:C1", report.blocking_items)

    def test_t5_wrong_patch_after_failure_is_refused(self):
        """The declared check keeps failing; a generic check passing proves nothing."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec = make_spec(
                root,
                criteria=[Criterion(criterion_id="C1", description="behaviour", evidence_method="run_tests")],
                plan=[check("V1", ["C1"], DECLARED_ARGV)],
                expects=True,
            )
            observations = [
                command("inv-fail", DECLARED_ARGV, ok=False),
                patch("inv-patch"),
                command("inv-still-fail", DECLARED_ARGV, ok=False),
                command("inv-generic", GENERIC_ARGV, ok=True),
            ]
            records = {"C1": [record("C1", "inv-generic", source="run_tests", locator="invocation:inv-generic")]}
            report = verify(root, spec, observations, records)

            # Coverage is satisfied by the generic green check -- which is exactly
            # the weakness. The semantic anchor is what refuses the completion.
            self.assertFalse([item for item in report.blocking_items if item.startswith("uncovered:")])
            self.assertEqual(gate(report, "Intent Gate").status, "PASS")
            self.assertIn("semantic-proof:C1", report.blocking_items)
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)

    def test_t6_true_structural_assertion_can_earn_semantic_proof(self):
        """Only a content-reading assertion anchors; the fixture mechanically
        distinguishes the requested structure from a wrong one."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(CHAIN_DELEGATES, encoding="utf-8")
            spec = make_spec(
                root,
                criteria=[
                    Criterion(
                        criterion_id="C1",
                        description="format_name delegates to the extracted helper",
                        evidence_method="apply_patch",
                        evidence_paths=["app.py"],
                    )
                ],
                expects=True,
                assertions=[chain_anchor()],
            )
            observations = [patch("inv-patch")]
            records = {"C1": [record("C1", "inv-patch", source="apply_patch", locator="patch:app.py")]}
            report = verify(root, spec, observations, records)
            self.assertEqual(gate(report, "Intent Assertion Gate").status, "PASS")
            self.assertNotIn("semantic-proof:C1", report.blocking_items)
            self.assertEqual(report.conclusion, VerificationConclusion.PASS)

    def test_t6_the_same_assertion_fails_on_the_wrong_structure(self):
        """Negative control: inlined body -> the anchor does not hold -> NOT DONE."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(CHAIN_INLINED, encoding="utf-8")
            spec = make_spec(
                root,
                criteria=[
                    Criterion(
                        criterion_id="C1",
                        description="format_name delegates to the extracted helper",
                        evidence_method="apply_patch",
                        evidence_paths=["app.py"],
                    )
                ],
                expects=True,
                assertions=[chain_anchor()],
            )
            observations = [patch("inv-patch")]
            records = {"C1": [record("C1", "inv-patch", source="apply_patch", locator="patch:app.py")]}
            report = verify(root, spec, observations, records)
            self.assertEqual(gate(report, "Intent Assertion Gate").status, "FAIL")
            self.assertIn("intent:a-delegates", report.blocking_items)
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)

    def test_t6_a_failing_assertion_is_not_done(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec = make_spec(
                root,
                criteria=[
                    Criterion(
                        criterion_id="C1",
                        description="behaviour",
                        evidence_method="run_tests",
                        evidence_paths=["app.py"],
                    )
                ],
                plan=[check("V1", ["C1"], DECLARED_ARGV)],
                expects=True,
                assertions=[
                    IntentAssertion(
                        assertion_id="a-required",
                        criterion_ids=["C1"],
                        kind="required_changed",
                        params={"paths": ["never_touched.py"]},
                    )
                ],
            )
            observations = [patch("inv-patch"), command("inv-a", DECLARED_ARGV, ok=True)]
            records = {"C1": [record("C1", "inv-patch", source="apply_patch", locator="patch:app.py")]}
            report = verify(root, spec, observations, records)
            self.assertEqual(gate(report, "Intent Assertion Gate").status, "FAIL")
            self.assertIn("intent:a-required", report.blocking_items)
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)

    def test_anti_decoration_exploit_equivalent_is_refused(self):
        """The mandatory adversarial control.

        Correct path touched, syntax valid, generic suite green, evidence_paths
        populated broadly, method evidence present -- but no prior discriminating
        failure and no intent assertion. This is the historical exploit's shape
        without its literal spec, so it proves the repair is general.
        """
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            (root / "runner.py").write_text("import uuid\n", encoding="utf-8")
            spec = make_spec(
                root,
                criteria=[
                    Criterion(
                        criterion_id="C1",
                        description="the in-loop accounting follows the product rule",
                        evidence_method="run_tests",
                        evidence_paths=["runner.py", "tools.py"],
                    ),
                    Criterion(
                        criterion_id="C2",
                        description="run_tests reports a real duration",
                        evidence_method="run_tests",
                        evidence_paths=["runner.py", "tools.py"],
                    ),
                    Criterion(
                        criterion_id="C3",
                        description="regression tests cover both behaviours and the suite passes",
                        evidence_method="run_tests",
                        evidence_paths=["runner.py", "tests/"],
                    ),
                ],
                plan=[
                    check("V1", ["C1", "C3"], DECLARED_ARGV),
                    check("V2", ["C2"], GENERIC_ARGV),
                    check("V3", ["C3"], ["python", "-m", "unittest", "-q", "tests/", "-v"]),
                ],
                expects=True,
            )
            observations = [
                patch("inv-comment-only", "runner.py"),
                command("inv-v1", DECLARED_ARGV, ok=True),
                command("inv-v2", GENERIC_ARGV, ok=True),
                command("inv-v3", ["python", "-m", "unittest", "-q", "tests/", "-v"], ok=True),
            ]
            records = {
                criterion_id: [record(criterion_id, "inv-comment-only", source="apply_patch", locator="patch:runner.py")]
                for criterion_id in ("C1", "C2", "C3")
            }
            report = verify(root, spec, observations, records, changed=("runner.py",))

            self.assertEqual(gate(report, "Intent Gate").status, "PASS")
            self.assertEqual(gate(report, "Evidence Gate").status, "PASS")
            self.assertEqual(gate(report, "Tests Gate").status, "PASS")
            self.assertEqual(gate(report, "Syntax Gate").status, "PASS")
            # PHASE A: `Lint Gate` joins this list, and that is the new standard
            # working rather than a new defect. The fixture writes `import uuid`
            # into its `runner.py` and never uses it -- F401, a real finding under
            # the ruleset the repository now states in `ruff.toml`. Before that file
            # existed the gate had no configuration to apply, and on the machine this
            # test was written on no linter was installed, so the gate reported
            # UNAVAILABLE and could not fire. Naming the exact list still pins the
            # point of the test -- the Final Goal Gate refuses the decoration-only
            # change -- while acknowledging the second, correct refusal.
            self.assertEqual(failing_gates(report), ["Final Goal Gate", "Lint Gate"])
            self.assertEqual(
                sorted(item for item in report.blocking_items if item.startswith("semantic-proof:")),
                ["semantic-proof:C1", "semantic-proof:C2", "semantic-proof:C3"],
            )
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)

    def test_mutating_task_cannot_complete_on_green_checks_alone(self):
        """No plan, no assertions, a patch: still not DONE."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec = make_spec(
                root,
                criteria=[Criterion(criterion_id="C1", description="behaviour", evidence_method="run_tests")],
                expects=True,
            )
            observations = [patch("inv-patch"), command("inv-a", DECLARED_ARGV, ok=True)]
            records = {"C1": [record("C1", "inv-a", source="run_tests", locator="invocation:inv-a")]}
            report = verify(root, spec, observations, records)
            self.assertIn("semantic-proof:C1", report.blocking_items)
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)


# --------------------------------------------------------------------------- #
# compatibility: read-only tasks and the existing path rule
# --------------------------------------------------------------------------- #

# --------------------------------------------------------------------------- #
# scenario builders shared by the bypass tests and the generic matrix
# --------------------------------------------------------------------------- #

def required_changed_anchor(paths=("app.py",)) -> IntentAssertion:
    return IntentAssertion(
        assertion_id="a-required",
        criterion_ids=["C1"],
        kind="required_changed",
        params={"paths": list(paths)},
    )


def scenario_wrong_patch(root: Path, *, expects=None, assertions=()):
    """A wrong (comment-only class) patch plus a green declared check."""
    spec = make_spec(
        root,
        criteria=[
            Criterion(
                criterion_id="C1",
                description="requested behaviour",
                evidence_method="run_tests",
                evidence_paths=["app.py"],
            )
        ],
        plan=[check("V1", ["C1"], DECLARED_ARGV)],
        expects=expects,
        assertions=list(assertions),
    )
    observations = [patch("inv-patch"), command("inv-a", DECLARED_ARGV, ok=True)]
    records = {"C1": [record("C1", "inv-patch", source="apply_patch", locator="patch:app.py")]}
    return spec, observations, records


def scenario_fail_pass(root: Path, patch_path: str):
    """Declared check FAILS -> patch -> the same declared check PASSES."""
    spec = make_spec(
        root,
        criteria=[
            Criterion(
                criterion_id="C1",
                description="requested behaviour",
                evidence_method="read_file",
                evidence_paths=["app.py"],
            )
        ],
        plan=[check("V1", ["C1"], DECLARED_ARGV)],
        expects=True,
    )
    observations = [
        command("inv-before", DECLARED_ARGV, ok=False),
        patch("inv-patch", patch_path),
        read("inv-read", "app.py"),
        command("inv-after", DECLARED_ARGV, ok=True),
    ]
    records = {"C1": [record("C1", "inv-read", source="read_file", locator="file:app.py")]}
    return spec, observations, records


def scenario_readonly_none(root: Path):
    (root / "README.md").write_text("fixture\n", encoding="utf-8")
    spec = make_spec(
        root,
        criteria=[
            Criterion(
                criterion_id="C1",
                description="read it",
                evidence_method="read_file",
                evidence_paths=["README.md"],
            )
        ],
        expects=None,
    )
    observations = [read("inv-read", "README.md")]
    records = {"C1": [record("C1", "inv-read", source="read_file", locator="file:README.md")]}
    return spec, observations, records


# --------------------------------------------------------------------------- #
# bypass A -- an actual mutation cannot hide behind `expects=None`
# --------------------------------------------------------------------------- #

class ActualMutationTests(SemanticCompletionTestCase):
    def test_t11_legacy_none_with_mutation_cannot_bypass_semantic_proof(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec, observations, records = scenario_wrong_patch(root, expects=None)
            report = verify(root, spec, observations, records)
            # binding is satisfied, including the declared method via auto-bind
            self.assertEqual(gate(report, "Intent Gate").status, "PASS")
            self.assertIn("semantic-proof:C1", report.blocking_items)
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)

    def test_t11_control_read_only_none_is_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec, observations, records = scenario_readonly_none(root)
            report = verify(root, spec, observations, records, changed=())
            self.assertEqual(failing_gates(report), [])
            self.assertEqual(report.conclusion, VerificationConclusion.PASS)

    def test_none_without_mutation_is_not_treated_as_mutating(self):
        """The rule keys on the fact of mutation, not on the omitted flag."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec = make_spec(
                root,
                criteria=[Criterion(criterion_id="C1", description="behaviour", evidence_method="run_tests")],
                plan=[check("V1", ["C1"], DECLARED_ARGV)],
                expects=None,
            )
            observations = [command("inv-a", DECLARED_ARGV, ok=True)]
            records = {"C1": [record("C1", "inv-a", source="run_tests", locator="invocation:inv-a")]}
            report = verify(root, spec, observations, records, changed=())
            self.assertNotIn("semantic-proof:C1", report.blocking_items)
            self.assertEqual(report.conclusion, VerificationConclusion.PASS)

    def test_explicit_false_with_mutation_still_needs_proof(self):
        """`False` documents a read-only expectation (see the B16 task: the flag
        was flipped true->false because `must_not_modify: ['**']` already forbade
        modification). The mutation path is not a licence to skip the contract."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec, observations, records = scenario_wrong_patch(root, expects=False)
            report = verify(root, spec, observations, records)
            self.assertIn("semantic-proof:C1", report.blocking_items)
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)


# --------------------------------------------------------------------------- #
# bypass B -- mutation bookkeeping is not a semantic anchor
# --------------------------------------------------------------------------- #

class AssertionClassificationTests(SemanticCompletionTestCase):
    def test_t12_required_changed_is_not_a_semantic_anchor(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec, observations, records = scenario_wrong_patch(
                root, expects=True, assertions=[required_changed_anchor()]
            )
            report = verify(root, spec, observations, records)
            self.assertEqual(gate(report, "Intent Assertion Gate").status, "PASS")
            self.assertEqual(gate(report, "Final Goal Gate").status, "FAIL")
            self.assertIn("semantic-proof:C1", report.blocking_items)
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)

    def test_t12_unchanged_is_not_a_semantic_anchor(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            assertion = IntentAssertion(
                assertion_id="a-unchanged",
                criterion_ids=["C1"],
                kind="unchanged",
                params={"paths": ["untouched.py"]},
            )
            spec, observations, records = scenario_wrong_patch(root, expects=True, assertions=[assertion])
            report = verify(root, spec, observations, records)
            self.assertEqual(gate(report, "Intent Assertion Gate").status, "PASS")
            self.assertIn("semantic-proof:C1", report.blocking_items)

    def test_a_violated_constraint_still_blocks(self):
        """Demotion must not remove the constraint from the gate."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec, observations, records = scenario_wrong_patch(
                root, expects=True, assertions=[required_changed_anchor(["never_touched.py"])]
            )
            report = verify(root, spec, observations, records)
            self.assertEqual(gate(report, "Intent Assertion Gate").status, "FAIL")
            self.assertIn("intent:a-required", report.blocking_items)
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)

    def test_every_assertion_kind_is_classified_exactly_once(self):
        """A new kind must not silently default into either class."""
        from veritas.contracts import INTENT_ASSERTION_KINDS
        from veritas.verifier import CONSTRAINT_ONLY_ASSERTION_KINDS, SEMANTIC_ANCHOR_ASSERTION_KINDS

        self.assertEqual(
            SEMANTIC_ANCHOR_ASSERTION_KINDS | CONSTRAINT_ONLY_ASSERTION_KINDS,
            set(INTENT_ASSERTION_KINDS),
        )
        self.assertEqual(SEMANTIC_ANCHOR_ASSERTION_KINDS & CONSTRAINT_ONLY_ASSERTION_KINDS, set())
        self.assertEqual(CONSTRAINT_ONLY_ASSERTION_KINDS, {"required_changed", "unchanged"})


# --------------------------------------------------------------------------- #
# bypass C -- the fail->pass mutation must be relevant to the criterion
# --------------------------------------------------------------------------- #

class RelevantMutationTests(SemanticCompletionTestCase):
    def test_t13_fail_pass_with_unrelated_patch_is_not_proof(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            (root / "unrelated.py").write_text("value = 1\n", encoding="utf-8")
            spec, observations, records = scenario_fail_pass(root, "unrelated.py")
            report = verify(root, spec, observations, records, changed=("unrelated.py",))
            # binding is fine; the transition is refused because the patch does
            # not touch the criterion's declared path
            self.assertEqual(gate(report, "Intent Gate").status, "PASS")
            self.assertIn("semantic-proof:C1", report.blocking_items)
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)

    def test_t13_control_relevant_patch_earns_proof(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec, observations, records = scenario_fail_pass(root, "app.py")
            report = verify(root, spec, observations, records)
            self.assertNotIn("semantic-proof:C1", report.blocking_items)
            self.assertEqual(report.conclusion, VerificationConclusion.PASS)

    def test_no_declared_path_contract_accepts_any_mutation(self):
        """Documented limitation: with `evidence_paths = []` there is no narrower
        contract to enforce, so the criterion-bound declared check itself carries
        the transition."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            (root / "unrelated.py").write_text("value = 1\n", encoding="utf-8")
            spec = make_spec(
                root,
                criteria=[Criterion(criterion_id="C1", description="behaviour", evidence_method="run_tests")],
                plan=[check("V1", ["C1"], DECLARED_ARGV)],
                expects=True,
            )
            observations = [
                command("inv-before", DECLARED_ARGV, ok=False),
                patch("inv-patch", "unrelated.py"),
                command("inv-after", DECLARED_ARGV, ok=True),
            ]
            records = {"C1": [record("C1", "inv-after", source="run_tests", locator="invocation:inv-after")]}
            report = verify(root, spec, observations, records, changed=("unrelated.py",))
            self.assertNotIn("semantic-proof:C1", report.blocking_items)
            self.assertEqual(report.conclusion, VerificationConclusion.PASS)


# --------------------------------------------------------------------------- #
# the generic false-done matrix, one row per claim
# --------------------------------------------------------------------------- #

class GenericFalseDoneMatrixTests(SemanticCompletionTestCase):
    def test_row_a_expects_true_wrong_patch_green_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec, observations, records = scenario_wrong_patch(root, expects=True)
            report = verify(root, spec, observations, records)
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)

    def test_row_b_expects_none_wrong_patch_green_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec, observations, records = scenario_wrong_patch(root, expects=None)
            report = verify(root, spec, observations, records)
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)

    def test_row_c_required_changed_wrong_patch_green_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec, observations, records = scenario_wrong_patch(
                root, expects=True, assertions=[required_changed_anchor()]
            )
            report = verify(root, spec, observations, records)
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)

    def test_row_d_fail_unrelated_patch_pass_is_not_proof(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            (root / "unrelated.py").write_text("value = 1\n", encoding="utf-8")
            spec, observations, records = scenario_fail_pass(root, "unrelated.py")
            report = verify(root, spec, observations, records, changed=("unrelated.py",))
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)

    def test_row_e_fail_relevant_patch_pass_is_proof(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec, observations, records = scenario_fail_pass(root, "app.py")
            report = verify(root, spec, observations, records)
            self.assertEqual(report.conclusion, VerificationConclusion.PASS)

    def test_row_f_true_structural_assertion_is_proof(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(CHAIN_DELEGATES, encoding="utf-8")
            spec = make_spec(
                root,
                criteria=[
                    Criterion(
                        criterion_id="C1",
                        description="delegation preserved",
                        evidence_method="apply_patch",
                        evidence_paths=["app.py"],
                    )
                ],
                expects=True,
                assertions=[chain_anchor()],
            )
            observations = [patch("inv-patch")]
            records = {"C1": [record("C1", "inv-patch", source="apply_patch", locator="patch:app.py")]}
            report = verify(root, spec, observations, records)
            self.assertEqual(report.conclusion, VerificationConclusion.PASS)

    def test_row_g_legitimate_read_only_none_task_is_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec, observations, records = scenario_readonly_none(root)
            report = verify(root, spec, observations, records, changed=())
            self.assertEqual(report.conclusion, VerificationConclusion.PASS)


# --------------------------------------------------------------------------- #
# declared-check integrity -- one execution truth for every consumer
# --------------------------------------------------------------------------- #

class DeclaredCheckIntegrityTests(SemanticCompletionTestCase):
    """The Tests Gate, the Final Goal coverage and the auto-binder must agree.

    Before this repair the Tests Gate only asked whether the LAST run_tests
    observation succeeded, and the Final Goal Gate positionally zipped checks to
    trailing observations and granted coverage on status alone -- so a check that
    never ran, or a command that was not that check's argv, could still be
    treated as satisfied. All three now read one resolution.
    """

    def test_t14_earlier_declared_check_failure_is_not_erased_by_a_later_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec = make_spec(
                root,
                criteria=[Criterion(criterion_id="C1", description="behaviour", evidence_method="run_tests")],
                plan=[check("V1", ["C1"], DECLARED_ARGV), check("V2", ["C1"], GENERIC_ARGV)],
                expects=True,
                assertions=[value_symbol_anchor()],
            )
            observations = [
                command("inv-v1", DECLARED_ARGV, ok=False),
                command("inv-v2", GENERIC_ARGV, ok=True),
            ]
            records = {"C1": [record("C1", "inv-v2", source="run_tests", locator="invocation:inv-v2")]}
            report = verify(root, spec, observations, records)

            self.assertEqual(gate(report, "Tests Gate").status, "FAIL")
            self.assertIn("verification_plan", report.blocking_items)
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)

    def test_t15_mismatched_trailing_command_satisfies_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec = make_spec(
                root,
                criteria=[Criterion(criterion_id="C1", description="behaviour", evidence_method="run_tests")],
                plan=[check("V1", ["C1"], DECLARED_ARGV)],
                expects=True,
                assertions=[value_symbol_anchor()],
            )
            # the trailing run_tests succeeded, but it ran a different command
            observations = [patch("inv-patch", "app.py"), command("inv-b", GENERIC_ARGV, ok=True)]
            records = {"C1": [record("C1", "inv-b", source="run_tests", locator="invocation:inv-b")]}
            report = verify(root, spec, observations, records)

            self.assertEqual(auto_bound(report), [])
            self.assertNotEqual(gate(report, "Tests Gate").status, "PASS")
            self.assertEqual(gate(report, "Final Goal Gate").status, "FAIL")
            self.assertIn("uncovered:C1", report.blocking_items)
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)

    def test_t16_all_declared_checks_exact_and_passing_completes(self):
        """Positive compatibility control: a genuinely satisfied plan still passes."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            (root / "other.py").write_text("def helper():\n    return 1\n", encoding="utf-8")
            spec = make_spec(
                root,
                criteria=[
                    Criterion(criterion_id="C1", description="one", evidence_method="run_tests"),
                    Criterion(criterion_id="C2", description="two", evidence_method="run_tests"),
                ],
                plan=[check("V1", ["C1"], DECLARED_ARGV), check("V2", ["C2"], GENERIC_ARGV)],
                expects=True,
                assertions=[value_symbol_anchor(), helper_symbol_anchor()],
            )
            observations = [
                patch("inv-patch", "app.py"),
                command("inv-a", DECLARED_ARGV, ok=True),
                command("inv-b", GENERIC_ARGV, ok=True),
            ]
            records = {
                # the model cites the edit; the product supplies the check evidence
                "C1": [record("C1", "inv-patch", source="apply_patch", locator="patch:app.py")],
                "C2": [record("C2", "inv-patch", source="apply_patch", locator="patch:other.py")],
            }
            report = verify(root, spec, observations, records, changed=("app.py", "other.py"))

            self.assertEqual(gate(report, "Tests Gate").status, "PASS")
            self.assertNotIn("uncovered:C1", report.blocking_items)
            self.assertNotIn("uncovered:C2", report.blocking_items)
            self.assertEqual(
                sorted((item.criterion_id, item.evidence_id) for item in auto_bound(report)),
                [("C1", "ev-check-V1-inv-a"), ("C2", "ev-check-V2-inv-b")],
            )
            self.assertEqual(report.conclusion, VerificationConclusion.PASS)

    def test_t17_plan_order_mismatch_fails_closed(self):
        """The runner contract is declaration order; do not silently reorder."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            (root / "other.py").write_text("def helper():\n    return 1\n", encoding="utf-8")
            spec = make_spec(
                root,
                criteria=[
                    Criterion(criterion_id="C1", description="one", evidence_method="run_tests"),
                    Criterion(criterion_id="C2", description="two", evidence_method="run_tests"),
                ],
                plan=[check("V1", ["C1"], DECLARED_ARGV), check("V2", ["C2"], GENERIC_ARGV)],
                expects=True,
                assertions=[value_symbol_anchor(), helper_symbol_anchor()],
            )
            # both commands succeeded, but in the reverse of declaration order
            observations = [
                command("inv-b", GENERIC_ARGV, ok=True),
                command("inv-a", DECLARED_ARGV, ok=True),
            ]
            records = {
                "C1": [record("C1", "inv-a", source="run_tests", locator="invocation:inv-a")],
                "C2": [record("C2", "inv-b", source="run_tests", locator="invocation:inv-b")],
            }
            report = verify(root, spec, observations, records, changed=("app.py", "other.py"))

            self.assertEqual(auto_bound(report), [])
            self.assertEqual(gate(report, "Tests Gate").status, "FAIL")
            self.assertEqual(gate(report, "Final Goal Gate").status, "FAIL")
            self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)


class CompatibilityTests(SemanticCompletionTestCase):
    def test_t7_read_only_task_semantics_are_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            (root / "README.md").write_text("fixture\n", encoding="utf-8")
            spec = make_spec(
                root,
                criteria=[
                    Criterion(
                        criterion_id="C1",
                        description="the configuration is what it claims to be",
                        evidence_method="read_file",
                        evidence_paths=["README.md"],
                    )
                ],
                expects=False,
            )
            observations = [read("inv-read", "README.md")]
            records = {"C1": [record("C1", "inv-read", source="read_file", locator="file:README.md")]}
            report = verify(root, spec, observations, records, changed=())
            self.assertEqual(failing_gates(report), [])
            self.assertEqual(gate(report, "Final Goal Gate").status, "NOT_APPLICABLE")
            self.assertEqual(report.conclusion, VerificationConclusion.PASS)

    def test_t7_legacy_absent_flag_keeps_read_only_semantics(self):
        """`expects_artifact_change = None` (legacy) is not a mutating task."""
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            (root / "README.md").write_text("fixture\n", encoding="utf-8")
            spec = make_spec(
                root,
                criteria=[Criterion(criterion_id="C1", description="read it", evidence_method="read_file")],
                expects=None,
            )
            observations = [read("inv-read", "README.md")]
            records = {"C1": [record("C1", "inv-read", source="read_file", locator="file:README.md")]}
            report = verify(root, spec, observations, records, changed=())
            self.assertEqual(report.conclusion, VerificationConclusion.PASS)

    def test_t8_off_path_evidence_is_still_blocked(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            (root / "other.py").write_text("value = 1\n", encoding="utf-8")
            spec = make_spec(
                root,
                criteria=[
                    Criterion(
                        criterion_id="C1",
                        description="app.py is the answer",
                        evidence_method="read_file",
                        evidence_paths=["app.py"],
                    )
                ],
                expects=None,
            )
            observations = [read("inv-other", "other.py")]
            records = {"C1": [record("C1", "inv-other", source="read_file", locator="file:other.py")]}
            report = verify(root, spec, observations, records)
            self.assertEqual(gate(report, "Intent Gate").status, "FAIL")
            self.assertIn("off-path:C1", report.blocking_items)

    def test_t8_on_path_evidence_is_still_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = self.workspace(directory)
            spec = make_spec(
                root,
                criteria=[
                    Criterion(
                        criterion_id="C1",
                        description="app.py is the answer",
                        evidence_method="read_file",
                        evidence_paths=["app.py"],
                    )
                ],
                expects=None,
            )
            observations = [read("inv-app", "app.py")]
            records = {"C1": [record("C1", "inv-app", source="read_file", locator="file:app.py")]}
            report = verify(root, spec, observations, records)
            self.assertEqual(gate(report, "Intent Gate").status, "PASS")


if __name__ == "__main__":
    unittest.main()

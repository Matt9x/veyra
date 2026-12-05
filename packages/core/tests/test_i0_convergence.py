"""I0 locks -- convergence & verification discipline.

H1 showed the failure is not the first action (it lands at ~14% of budget) but the
run's inability to converge afterwards: after a mutation it returns to broad
exploration instead of running a task-defined fresh verification, and dies on
budget with no `propose_finish` and no Verifier verdict.

These locks pin the machine-owned obligation that closes that loop, plus the
freshness invariant: a verification that passed *before* the latest mutation is
not evidence about the code that exists now.
"""

import hashlib
import tempfile
import unittest
from pathlib import Path

from veritas.contracts import (
    ActorDecision,
    Criterion,
    ProviderResponse,
    TaskSpec,
    VerificationCheck,
)
from veritas.context import ContextBuilder
from veritas.owner_migration import DisposableFixtureScope
from veritas.runner import AgentRunner
from veritas.state import RunState
from veritas.store import StateStore
from veritas.tools import ToolRuntime
from veritas.verification_debt import (
    CONVERGENCE_NUDGE_THRESHOLD,
    STATUS_FAILED,
    STATUS_FRESH_PASS,
    STATUS_NOT_RUN,
    STATUS_STALE,
    VerificationDebt,
    check_matches,
    normalize_argv,
)

CHECK_ARGV = ["python", "-c", "print(1)"]


def make_spec(root: Path) -> TaskSpec:
    return TaskSpec(
        task_id="i0",
        repo_root=str(root),
        request="converge after editing",
        allowed_paths=["src"],
        success_conditions=[Criterion(criterion_id="C1", description="verified", evidence_method="run_tests")],
        verification_plan=[
            VerificationCheck(check_id="V1", criterion_ids=["C1"], argv=list(CHECK_ARGV), cwd=".", applicable=True)
        ],
        budget={"max_tool_calls": 60, "max_model_requests": 60},
    )


def edit_decision(root: Path, path: str, old: str, new: str) -> ActorDecision:
    expected = hashlib.sha256((root / path).read_bytes()).hexdigest()
    return ActorDecision(
        kind="tool_call",
        name="apply_patch",
        args={"changes": [{"op": "update", "path": path, "old_lines": [old], "new_lines": [new], "expected_hash": expected}]},
    )


def read_decision(path: str = "src/a.py") -> ActorDecision:
    return ActorDecision(kind="tool_call", name="read_file", args={"path": path})


def verify_decision(argv: list[str] | None = None) -> ActorDecision:
    return ActorDecision(kind="tool_call", name="run_tests", args={"commands": [list(argv or CHECK_ARGV)], "cwd": "."})


def ask_decision() -> ActorDecision:
    return ActorDecision(kind="request_input", question="stop?")


class RecordingProvider:
    provider_id = "fixture"
    model_id = "i0-fixture"

    def __init__(self, decisions):
        self.decisions = list(decisions)
        self.contexts: list[str] = []
        self.calls = 0

    @property
    def manifest(self):
        return {"provider_id": self.provider_id, "model_id": self.model_id, "config_hash": "fixture"}

    def decide_response(self, context: str) -> ProviderResponse:
        self.contexts.append(context)
        step = self.decisions[min(self.calls, len(self.decisions) - 1)]
        self.calls += 1
        return ProviderResponse(decision=step)


class ArgvMatchTests(unittest.TestCase):
    def test_a_leading_interpreter_is_ignored(self):
        self.assertEqual(
            normalize_argv(["C:/venv/python.exe", "-m", "pytest", "tests/", "-q"]),
            normalize_argv(["python", "-m", "pytest", "tests/", "-q"]),
        )

    def test_spec_check_matches_the_model_command_across_interpreters(self):
        self.assertTrue(check_matches(["python", "-m", "pytest", "tests/", "-q"], ["C:/venv/python.exe", "-m", "pytest", "tests/", "-q"]))

    def test_a_different_test_target_does_not_match(self):
        self.assertFalse(check_matches(["python", "-m", "pytest", "tests/a.py", "-q"], ["python", "-m", "pytest", "tests/b.py", "-q"]))


class DebtStateTests(unittest.TestCase):
    def build(self) -> VerificationDebt:
        with tempfile.TemporaryDirectory() as directory:
            return VerificationDebt(make_spec(Path(directory)))

    def record(self, debt, *, tool, status, data=None, tool_index=1, files=None):
        debt.record(tool=tool, status=status, data=data or {}, tool_index=tool_index, affected_files=files or [])

    def test_a_mutation_opens_the_obligation(self):
        debt = self.build()
        self.assertFalse(debt.verification_debt_active)
        self.record(debt, tool="apply_patch", status="SUCCEEDED", files=["src/a.py"])
        self.assertTrue(debt.verification_debt_active)
        self.assertEqual(debt.mutated_files, ["src/a.py"])
        self.assertIn("Unverified changes:", debt.unverified_change_lines())

    def test_a_fresh_matching_verification_clears_it(self):
        debt = self.build()
        self.record(debt, tool="apply_patch", status="SUCCEEDED", files=["src/a.py"])
        self.record(debt, tool="run_tests", status="SUCCEEDED", data={"results": [{"argv": CHECK_ARGV, "exit_code": 0}]})
        self.assertFalse(debt.verification_debt_active)
        self.assertEqual(debt.check_status["V1"], STATUS_FRESH_PASS)
        self.assertEqual(debt.verification_runs_after_mutation, 1)

    def test_a_verification_that_does_not_cover_a_declared_check_does_not_clear_it(self):
        debt = self.build()
        self.record(debt, tool="apply_patch", status="SUCCEEDED", files=["src/a.py"])
        self.record(debt, tool="run_tests", status="SUCCEEDED", data={"results": [{"argv": ["python", "-m", "pytest", "tests/other.py", "-q"], "exit_code": 0}]})
        self.assertTrue(debt.verification_debt_active, "an unrelated test is not fresh evidence for this task")

    def test_a_failed_verification_keeps_the_debt(self):
        debt = self.build()
        self.record(debt, tool="apply_patch", status="SUCCEEDED", files=["src/a.py"])
        self.record(debt, tool="run_tests", status="FAILED", data={"results": [{"argv": CHECK_ARGV, "exit_code": 1}]})
        self.assertTrue(debt.verification_debt_active)
        self.assertEqual(debt.check_status["V1"], STATUS_FAILED)

    def test_freshness_invariant_a_new_mutation_reopens_and_stales(self):
        debt = self.build()
        self.record(debt, tool="apply_patch", status="SUCCEEDED", files=["src/a.py"])
        self.record(debt, tool="run_tests", status="SUCCEEDED", data={"results": [{"argv": CHECK_ARGV, "exit_code": 0}]})
        self.assertEqual(debt.check_status["V1"], STATUS_FRESH_PASS)
        # edit again: the earlier PASS is not evidence about the new code
        self.record(debt, tool="apply_patch", status="SUCCEEDED", files=["src/b.py"])
        self.assertEqual(debt.check_status["V1"], STATUS_STALE)
        self.assertEqual(debt.stale_verification_count, 1)
        self.assertTrue(debt.verification_debt_active)

    def test_a_failed_mutation_opens_no_obligation(self):
        debt = self.build()
        self.record(debt, tool="apply_patch", status="FAILED", files=["src/a.py"])
        self.assertFalse(debt.verification_debt_active)

    def test_run_command_is_neither_progress_nor_evidence(self):
        debt = self.build()
        self.record(debt, tool="apply_patch", status="SUCCEEDED", files=["src/a.py"])
        tools_before = debt.tools_since_last_mutation
        self.record(debt, tool="run_command", status="SUCCEEDED", data={"argv": ["python", "-c", "print(1)"]})
        self.assertEqual(debt.tools_since_last_mutation, tools_before + 1)
        self.assertTrue(debt.verification_debt_active, "a run_command is exploration, not verification")

    def test_unverified_mutations_that_get_superseded_are_counted(self):
        debt = self.build()
        self.record(debt, tool="apply_patch", status="SUCCEEDED", files=["src/a.py"])
        self.record(debt, tool="apply_patch", status="SUCCEEDED", files=["src/b.py"])
        self.assertEqual(debt.mutations_without_followup_verification, 1)


class NudgeTests(unittest.TestCase):
    def test_the_directive_waits_for_the_frozen_threshold(self):
        with tempfile.TemporaryDirectory() as directory:
            debt = VerificationDebt(make_spec(Path(directory)))
        debt.record(tool="apply_patch", status="SUCCEEDED", data={}, tool_index=1, affected_files=["src/a.py"])
        for index in range(CONVERGENCE_NUDGE_THRESHOLD - 1):
            debt.record(tool="read_file", status="SUCCEEDED", data={}, tool_index=index + 2)
            self.assertIsNone(debt.convergence_directive(), "must not fire before the threshold")
        debt.record(tool="read_file", status="SUCCEEDED", data={}, tool_index=99)
        directive = debt.convergence_directive()
        self.assertIsNotNone(directive)
        self.assertIn("unverified code changes", directive.lower())

    def test_no_directive_without_a_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            debt = VerificationDebt(make_spec(Path(directory)))
        for index in range(CONVERGENCE_NUDGE_THRESHOLD + 2):
            debt.record(tool="read_file", status="SUCCEEDED", data={}, tool_index=index)
        self.assertIsNone(debt.convergence_directive())

    def test_the_threshold_is_frozen_at_the_documented_value(self):
        self.assertEqual(CONVERGENCE_NUDGE_THRESHOLD, 5)


class ReadinessTests(unittest.TestCase):
    def test_readiness_reflects_fresh_evidence_only(self):
        with tempfile.TemporaryDirectory() as directory:
            debt = VerificationDebt(make_spec(Path(directory)))
        readiness = debt.completion_readiness()
        self.assertEqual(readiness["criteria_with_fresh_evidence"], [])
        self.assertEqual(readiness["criteria_still_missing"], ["C1"])
        self.assertEqual(readiness["verification_stale_or_not_run"], ["V1"])

        debt.record(tool="run_tests", status="SUCCEEDED", data={"results": [{"argv": CHECK_ARGV, "exit_code": 0}]}, tool_index=1)
        readiness = debt.completion_readiness()
        self.assertEqual(readiness["criteria_with_fresh_evidence"], ["C1"])
        self.assertEqual(readiness["verification_fresh_pass"], ["V1"])
        # readiness is a view, never a completion signal
        self.assertNotIn("terminal_status", readiness)
        self.assertNotIn("propose_finish", readiness)

    def test_pending_verification_renders_the_specs_own_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            debt = VerificationDebt(make_spec(Path(directory)))
        pending = debt.pending_verification()
        self.assertEqual([item["check_id"] for item in pending], ["V1"])
        self.assertEqual(pending[0]["criteria"], ["C1"])
        self.assertEqual(pending[0]["status"], "not-run-after-latest-change")


class Z4RenderTests(unittest.TestCase):
    def test_i0_blocks_reach_the_recency_end_of_the_context(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            spec = make_spec(root)
            builder = ContextBuilder(workspace_root=root)
            text = builder.build(
                spec,
                RunState(run_id="r", task_id="i0"),
                [],
                unverified_changes=["Unverified changes:", "- src/a.py"],
                pending_verification=[{"check_id": "V1", "command": "python -m pytest", "criteria": ["C1"], "status": "stale"}],
                completion_readiness={"criteria_with_fresh_evidence": [], "criteria_still_missing": ["C1"], "verification_fresh_pass": [], "verification_still_missing": ["V1"]},
                convergence_directive="run the smallest relevant verification now",
            )
        self.assertIn("unverified_changes", text)
        self.assertIn("pending_verification", text)
        self.assertIn("completion_readiness", text)
        self.assertIn("convergence_directive", text)
        # and they live in the volatile Z4 region, never in the cached prefix
        prefix = text.split("⟦Z2:")[0]
        current_turn = text.split("⟦Z4:current-turn⟧", 1)[1]
        self.assertNotIn("unverified_changes", prefix)
        self.assertIn("unverified_changes", current_turn)


class DeterministicScenarioTests(unittest.TestCase):
    """No model: read read edit A edit B read x5 -> debt active and visible."""

    def test_drift_after_two_mutations_keeps_the_obligation_visible(self):
        decisions = [
            read_decision("src/a.py"),
            read_decision("src/b.py"),
            "EDIT_A",
            "EDIT_B",
            read_decision("src/a.py"),
            read_decision("src/b.py"),
            read_decision("src/a.py"),
            read_decision("src/b.py"),
            read_decision("src/a.py"),
            ask_decision(),
        ]
        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            (root / "src").mkdir()
            (root / "src" / "a.py").write_text("X = 1\n", encoding="utf-8")
            (root / "src" / "b.py").write_text("Y = 1\n", encoding="utf-8")
            resolved = [edit_decision(root, "src/a.py", "X = 1", "X = 2") if step == "EDIT_A" else step for step in decisions]
            resolved = [edit_decision(root, "src/b.py", "Y = 1", "Y = 2") if step == "EDIT_B" else step for step in resolved]

            spec = make_spec(root)
            provider = RecordingProvider(resolved)
            store = StateStore(root / "state.sqlite3")
            try:
                runner = AgentRunner(
                    provider=fixture_scope.bind_provider(provider),
                    runtime=ToolRuntime(root, allow_commands=True),
                    store=store,
                    fixture_scope=fixture_scope,
                )
                result = runner.run(spec)
            finally:
                store.close()

        debt = result.metrics["verification_debt"]
        self.assertTrue(debt["verification_debt_active"], "two mutations then five reads must leave the debt open")
        self.assertEqual(debt["mutated_files"], ["src/a.py", "src/b.py"])
        self.assertGreaterEqual(debt["reads_since_last_mutation"], 5)
        self.assertEqual(debt["check_status"]["V1"], STATUS_NOT_RUN)
        # the obligation and the pending plan were shown at the recency end
        latest = provider.contexts[-1]
        self.assertIn("unverified_changes", latest)
        self.assertIn("pending_verification", latest)
        self.assertIn("convergence_directive", latest)

    def test_running_the_declared_verification_clears_the_debt(self):
        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            (root / "src").mkdir()
            (root / "src" / "a.py").write_text("X = 1\n", encoding="utf-8")
            decisions = [
                edit_decision(root, "src/a.py", "X = 1", "X = 2"),
                verify_decision(),
                ask_decision(),
            ]
            spec = make_spec(root)
            provider = RecordingProvider(decisions)
            store = StateStore(root / "state.sqlite3")
            try:
                runner = AgentRunner(
                    provider=fixture_scope.bind_provider(provider),
                    runtime=ToolRuntime(root, allow_commands=True),
                    store=store,
                    fixture_scope=fixture_scope,
                )
                result = runner.run(spec)
            finally:
                store.close()

        debt = result.metrics["verification_debt"]
        self.assertFalse(debt["verification_debt_active"])
        self.assertEqual(debt["check_status"]["V1"], STATUS_FRESH_PASS)
        self.assertEqual(debt["verification_runs_after_mutation"], 1)
        self.assertEqual(debt["fresh_verification_passes"], 1)
        # once verified, the obligation stops being rendered
        self.assertNotIn("unverified_changes", provider.contexts[-1])


if __name__ == "__main__":
    unittest.main()

"""I1 locks -- declared verification execution fidelity.

I0 got the run to verify after a mutation. I0's real runs then stopped on a
narrower gap: the model reached for the full suite with `run_command`, which is
capped by max_command_timeout_s (300s), while the TaskSpec had already declared
that same command as a check with a 600s timeout. The generic path timed out,
the outcome was UNKNOWN, and the run honestly blocked.

I1 routes a command that IS a declared check onto the canonical verification
path -- and only that. These locks pin both halves: the match must be exact, and
everything else must stay exactly as it was.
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
from veritas.declared_verification import (
    argv_exactly_matches,
    match_declared_check,
    same_cwd,
)
from veritas.owner_migration import DisposableFixtureScope
from veritas.runner import AgentRunner
from veritas.store import StateStore
from veritas.tools import ToolRuntime
from veritas.verification_debt import STATUS_FRESH_PASS, STATUS_STALE

DECLARED_ARGV = ["python", "-c", "print('declared')"]
FAILING_ARGV = ["python", "-c", "raise SystemExit(3)"]
GENERIC_ARGV = ["python", "-c", "print('just exploring')"]
DECLARED_TIMEOUT = 600


def make_spec(root: Path, argv: list[str] | None = None, cwd: str = ".") -> TaskSpec:
    return TaskSpec(
        task_id="i1",
        repo_root=str(root),
        request="route the declared verification correctly",
        allowed_paths=["src"],
        success_conditions=[Criterion(criterion_id="C1", description="verified", evidence_method="run_tests")],
        verification_plan=[
            VerificationCheck(check_id="V3", criterion_ids=["C1"], argv=list(argv or DECLARED_ARGV), cwd=cwd, timeout_s=DECLARED_TIMEOUT)
        ],
        budget={"max_tool_calls": 40, "max_model_requests": 40},
    )


def run_command_decision(argv: list[str], cwd: str = ".") -> ActorDecision:
    return ActorDecision(kind="tool_call", name="run_command", args={"argv": list(argv), "cwd": cwd, "timeout_s": 120})


def edit_decision(root: Path, path: str, old: str, new: str) -> ActorDecision:
    expected = hashlib.sha256((root / path).read_bytes()).hexdigest()
    return ActorDecision(
        kind="tool_call",
        name="apply_patch",
        args={"changes": [{"op": "update", "path": path, "old_lines": [old], "new_lines": [new], "expected_hash": expected}]},
    )


def ask_decision() -> ActorDecision:
    return ActorDecision(kind="request_input", question="stop?")


class RecordingProvider:
    provider_id = "fixture"
    model_id = "i1-fixture"

    def __init__(self, decisions):
        self.decisions = list(decisions)
        self.calls = 0

    @property
    def manifest(self):
        return {"provider_id": self.provider_id, "model_id": self.model_id, "config_hash": "fixture"}

    def decide_response(self, context: str) -> ProviderResponse:
        step = self.decisions[min(self.calls, len(self.decisions) - 1)]
        self.calls += 1
        return ProviderResponse(decision=step)


def run_script(decisions, *, argv=None, cwd=".", allow_commands=True, with_source=True):
    with DisposableFixtureScope() as fixture_scope:
        root = fixture_scope.root
        if with_source:
            (root / "src").mkdir()
            (root / "src" / "a.py").write_text("X = 1\n", encoding="utf-8")
        spec = make_spec(root, argv=argv, cwd=cwd)
        resolved = []
        for step in decisions:
            resolved.append(edit_decision(root, "src/a.py", "X = 1", "X = 2") if step == "EDIT" else step)
        store = StateStore(root / "state.sqlite3")
        provider = RecordingProvider(resolved)
        try:
            runner = AgentRunner(
                provider=fixture_scope.bind_provider(provider),
                runtime=ToolRuntime(root, allow_commands=allow_commands),
                store=store,
                fixture_scope=fixture_scope,
            )
            result = runner.run(spec)
            observations = [event["payload"] for event in store.events(result.run_id) if event["event_type"] == "OBSERVATION"]
            routing = [event["payload"] for event in store.events(result.run_id) if event["event_type"] == "VERIFICATION_ROUTING"]
        finally:
            store.close()
    return result, observations, routing


class ExactMatchUnitTests(unittest.TestCase):
    def test_exact_argv_matches_across_interpreters(self):
        self.assertTrue(argv_exactly_matches(DECLARED_ARGV, ["C:/venv/python.exe", "-c", "print('declared')"]))

    def test_a_partial_argv_does_not_match(self):
        self.assertFalse(argv_exactly_matches(DECLARED_ARGV, ["python", "-c", "print('declared')", "-q"]))

    def test_a_similar_command_does_not_match(self):
        self.assertFalse(argv_exactly_matches(DECLARED_ARGV, ["python", "-c", "print('declared')  # same family"]))

    def test_a_pytest_family_command_does_not_match(self):
        declared = ["python", "-m", "pytest", "tests/", "-q"]
        self.assertFalse(argv_exactly_matches(declared, ["python", "-m", "pytest", "tests/test_tools.py", "-q"]))

    def test_cwd_normalization(self):
        self.assertTrue(same_cwd(".", "./"))
        self.assertFalse(same_cwd(".", "src"))

    def test_match_declared_check_ignores_non_command_tools(self):
        with tempfile.TemporaryDirectory() as directory:
            spec = make_spec(Path(directory))
        self.assertIsNone(match_declared_check(spec, tool="run_tests", args={"commands": [DECLARED_ARGV]}))
        self.assertIsNone(match_declared_check(spec, tool="read_file", args={"path": "a"}))

    def test_match_declared_check_returns_the_check_on_exact_match(self):
        with tempfile.TemporaryDirectory() as directory:
            spec = make_spec(Path(directory))
        matched = match_declared_check(spec, tool="run_command", args={"argv": DECLARED_ARGV, "cwd": "."})
        self.assertIsNotNone(matched)
        self.assertEqual(matched.check.check_id, "V3")
        self.assertEqual(matched.effective_timeout_s, DECLARED_TIMEOUT)


class LazyProvider:
    """Builds each decision at call time, so a patch hash reflects the file as it
    exists when that turn runs."""

    provider_id = "fixture"
    model_id = "i1-fixture"

    def __init__(self, factory):
        self.factory = factory
        self.calls = 0

    @property
    def manifest(self):
        return {"provider_id": self.provider_id, "model_id": self.model_id, "config_hash": "fixture"}

    def decide_response(self, context: str) -> ProviderResponse:
        decision = self.factory(self.calls)
        self.calls += 1
        return ProviderResponse(decision=decision)


class RoutingLockTests(unittest.TestCase):
    """Locks 1-5, 9, 10."""

    def test_1_exact_argv_and_cwd_is_canonicalized_to_run_tests(self):
        result, observations, routing = run_script([run_command_decision(DECLARED_ARGV), ask_decision()])
        self.assertEqual(observations[0]["tool"], "run_tests")
        self.assertEqual(result.metrics["declared_verification_routing"]["canonicalized_verification_count"], 1)
        self.assertEqual(routing[0]["requested_tool"], "run_command")
        self.assertEqual(routing[0]["effective_tool"], "run_tests")

    def test_2_the_canonical_timeout_comes_from_the_check_not_the_generic_cap(self):
        _, _, routing = run_script([run_command_decision(DECLARED_ARGV), ask_decision()])
        self.assertEqual(routing[0]["effective_timeout_s"], DECLARED_TIMEOUT)
        self.assertNotEqual(routing[0]["effective_timeout_s"], 120)  # the request's own generic timeout
        self.assertEqual(routing[0]["declared_timeout_s"], DECLARED_TIMEOUT)

    def test_3_a_different_cwd_is_not_canonicalized(self):
        result, observations, routing = run_script([run_command_decision(DECLARED_ARGV, cwd="src"), ask_decision()])
        self.assertEqual(observations[0]["tool"], "run_command")
        self.assertEqual(result.metrics["declared_verification_routing"]["canonicalized_verification_count"], 0)
        self.assertEqual(routing, [])

    def test_4_a_partial_or_similar_argv_is_not_canonicalized(self):
        for near_miss in ([*DECLARED_ARGV, "-q"], DECLARED_ARGV[:-1], [*DECLARED_ARGV, "--verbose"]):
            result, observations, _ = run_script([run_command_decision(near_miss), ask_decision()])
            self.assertEqual(observations[0]["tool"], "run_command", near_miss)
            self.assertEqual(result.metrics["declared_verification_routing"]["canonicalized_verification_count"], 0)

    def test_5_a_normal_run_command_remains_a_normal_run_command(self):
        result, observations, routing = run_script([run_command_decision(GENERIC_ARGV), ask_decision()])
        self.assertEqual(observations[0]["tool"], "run_command")
        self.assertEqual(result.metrics["declared_verification_routing"]["requested_run_command_matching_check_count"], 0)
        self.assertEqual(routing, [])

    def test_9_permission_semantics_are_unchanged(self):
        # without command permission neither the generic nor the canonical path
        # may execute, and the request is still counted as a match
        result, observations, routing = run_script([run_command_decision(DECLARED_ARGV), ask_decision()], allow_commands=False)
        self.assertEqual(observations[0]["status"], "DENIED")
        self.assertEqual(result.metrics["declared_verification_routing"]["requested_run_command_matching_check_count"], 1)
        self.assertEqual(result.metrics["declared_verification_routing"]["canonicalized_verification_count"], 0)
        self.assertFalse(routing[0]["canonicalized_verification"])

    def test_10_audit_preserves_requested_and_effective(self):
        _, _, routing = run_script([run_command_decision(DECLARED_ARGV), ask_decision()])
        audit = routing[0]
        self.assertEqual(audit["requested_argv"], DECLARED_ARGV)
        self.assertEqual(audit["verification_check_ids"], ["V3"])
        self.assertTrue(audit["canonicalized_verification"])
        self.assertEqual(audit["requested_cwd"], ".")
        self.assertIn("reason", audit)


class VerificationSemanticsTests(unittest.TestCase):
    """Locks 6-8: I0 freshness is not weakened by canonicalization."""

    def test_6_a_canonicalized_verification_that_fails_stays_failed(self):
        result, observations, _ = run_script(
            [run_command_decision(FAILING_ARGV), ask_decision()], argv=FAILING_ARGV
        )
        self.assertEqual(observations[0]["tool"], "run_tests")
        self.assertEqual(observations[0]["status"], "FAILED")
        self.assertEqual(result.metrics["verification_debt"]["check_status"]["V3"], "failed")

    def test_7_a_canonicalized_post_mutation_pass_is_fresh_verification(self):
        result, _, _ = run_script(["EDIT", run_command_decision(DECLARED_ARGV), ask_decision()])
        debt = result.metrics["verification_debt"]
        self.assertEqual(debt["check_status"]["V3"], STATUS_FRESH_PASS)
        self.assertFalse(debt["verification_debt_active"])
        self.assertEqual(debt["verification_runs_after_mutation"], 1)

    def test_8_a_mutation_after_the_pass_stales_it_again(self):
        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            (root / "src").mkdir()
            (root / "src" / "a.py").write_text("X = 1\n", encoding="utf-8")
            spec = make_spec(root)

            def factory(index):
                if index == 0:
                    return edit_decision(root, "src/a.py", "X = 1", "X = 2")
                if index == 1:
                    return run_command_decision(DECLARED_ARGV)
                if index == 2:
                    return edit_decision(root, "src/a.py", "X = 2", "X = 3")
                return ask_decision()

            store = StateStore(root / "state.sqlite3")
            provider = LazyProvider(factory)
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
        self.assertEqual(debt["check_status"]["V3"], STATUS_STALE)
        self.assertTrue(debt["verification_debt_active"], "freshness must survive canonicalization")

    def test_a_non_matching_run_command_never_clears_the_debt(self):
        result, _, _ = run_script(["EDIT", run_command_decision(GENERIC_ARGV), ask_decision()])
        self.assertTrue(result.metrics["verification_debt"]["verification_debt_active"])


if __name__ == "__main__":
    unittest.main()

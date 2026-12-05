"""P4-D: an obligation may request a verification action, and nothing besides.

The claim under test is narrow: the edge from a derived demand to the world PROPOSES a call,
it does not OBSERVE. So every control here measures one of three things -- that a lawful
demand really reached the existing runtime, that an unlawful one really did not, or that the
call which did run was judged by authorities that already existed (`ToolRuntime.authorize`,
the verifier's gates, ADR-0036) rather than by a new one this phase introduced.

The recording runtime is the only instrumentation. There is no second executor, second
sandbox or second binder to test, because P4-D adds none.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

from tests.adr0040_harness import TASK_ID, ScriptedActor, finish, make_spec
from veritas.owner_migration import DisposableFixtureScope
from veritas.contracts import (
    ActorDecision,
    Budget,
    Criterion,
    ObservationStatus,
    TaskSpec,
    VerificationConclusion,
)
from veritas.obligations import (
    ObligationAction,
    ObligationPolicy,
    ObligationRegistry,
    ObligationShape,
    VerificationObligation,
    action_for,
    permitted_verification_tools,
)
from veritas.runner import AgentRunner, ToolRuntime
from veritas.store import StateStore
from veritas.verifier import RuleVerifier

TARGET = "app.py"
READ_ONLY_TOOLS = frozenset({"read_file", "search", "list_files"})


def obligation(
    *,
    shape: ObligationShape = ObligationShape.REQUIRED_REVALIDATION,
    tool: str = "read_file",
    target: str = TARGET,
    argv: tuple[str, ...] = (),
    criterion_id: str = "C1",
) -> VerificationObligation:
    return VerificationObligation(
        criterion_id=criterion_id,
        shape=shape,
        target=target,
        tool=tool,
        probe_argv=list(argv),
        description="re-observe the file this run changed",
        raised_by="veritas:run-changed-this-file",
    )


def patch(path: str = TARGET, content: str = "x = 1\n") -> ActorDecision:
    return ActorDecision(
        kind="tool_call",
        name="apply_patch",
        args={"changes": [{"op": "create", "path": path, "content": content}]},
    )


def spec_for(root: str, **overrides) -> TaskSpec:
    payload: dict = {
        "task_id": TASK_ID,
        "repo_root": root,
        "request": "prove you can change the repo",
        "success_conditions": [
            Criterion(
                criterion_id="C1",
                description="the module still parses",
                evidence_method="read_file",
                evidence_paths=[TARGET],
            )
        ],
        "allowed_paths": [TARGET],
    }
    payload.update(overrides)
    return TaskSpec(**payload)


class RequestShapeTests(unittest.TestCase):
    """A demand becomes one call of an existing tool, in a closed vocabulary."""

    def test_d_nc1_a_legal_observation_request_is_one_read_of_the_locator(self) -> None:
        action = action_for(obligation())
        self.assertEqual((action.tool, action.call_args()), ("read_file", {"path": TARGET}))

    def test_a_revalidation_asks_to_look_at_the_same_place_again(self) -> None:
        action = action_for(obligation(shape=ObligationShape.REQUIRED_OBSERVATION, tool="search", target="src"))
        self.assertEqual((action.tool, action.call_args()), ("search", {"path": "src"}))

    def test_a_probe_request_is_one_command_and_carries_only_the_argv(self) -> None:
        action = action_for(
            obligation(shape=ObligationShape.REQUIRED_PROBE, tool="run_command", argv=(sys.executable, "-c", "print(1)"))
        )
        self.assertEqual(action.tool, "run_command")
        self.assertEqual(sorted(action.call_args()), ["argv", "cwd"])

    def test_a_request_cannot_name_a_tool_outside_the_closed_vocabulary(self) -> None:
        for tool in ("apply_patch", "run_tests", "git_status", "python"):
            with self.subTest(tool=tool):
                with self.assertRaises(ValueError):
                    ObligationAction(obligation="obl-x", criterion_id="C1", tool=tool, path=TARGET)

    def test_the_request_carries_no_evidence_verdict_or_widening_field(self) -> None:
        # INV-6 / §6.3. A field able to hold a result, a verdict or a permission would turn
        # this proposal type into a second authority sitting beside the verifier.
        self.assertEqual(
            set(ObligationAction.__dataclass_fields__),
            {"obligation", "criterion_id", "tool", "path", "argv"},
        )

    def test_a_demand_whose_tool_has_no_call_behind_it_produces_nothing(self) -> None:
        # §6.1: no invented executor. A demand phrased in a tool the closed shapes cannot run
        # is a question for a human, not a licence to build a new path.
        self.assertIsNone(action_for(obligation(tool="run_tests")))
        self.assertIsNone(action_for(obligation(tool="apply_patch")))

    def test_payload_and_shape_must_agree_before_a_request_can_exist(self) -> None:
        with self.assertRaises(ValueError):
            obligation(argv=(sys.executable, "-c", "print(1)"))
        with self.assertRaises(ValueError):
            obligation(shape=ObligationShape.REQUIRED_PROBE, tool="run_command", argv=())


class PermissionIsReadNotAssertedTests(unittest.TestCase):
    """§5.7 / §6.2: wanting proof never widens what may run."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "README.md").write_text("fixture\n", encoding="utf-8")

    def test_command_tools_come_from_the_runtimes_existing_grant(self) -> None:
        self.assertEqual(permitted_verification_tools(False), READ_ONLY_TOOLS)
        self.assertIn("run_command", permitted_verification_tools(True))

    def test_a_probe_without_the_command_grant_never_activates(self) -> None:
        decision, opened = ObligationRegistry(ObligationPolicy()).activate(
            obligation(shape=ObligationShape.REQUIRED_PROBE, tool="run_command", argv=(sys.executable,)),
            spec=make_spec(str(self.root), criterion_id="C1"),
            permitted_tools=permitted_verification_tools(False),
            tool_calls_used=0,
        )
        self.assertFalse(decision.permission_preserving)
        self.assertFalse(decision.auto_activate)
        self.assertFalse(opened)

    def test_a_deny_listed_executable_is_not_an_inert_probe(self) -> None:
        decision, _opened = ObligationRegistry(ObligationPolicy()).activate(
            obligation(shape=ObligationShape.REQUIRED_PROBE, tool="run_command", argv=("del", TARGET)),
            spec=make_spec(str(self.root), criterion_id="C1"),
            permitted_tools=permitted_verification_tools(True),
            tool_calls_used=0,
        )
        self.assertFalse(decision.permission_preserving)

    def test_d_nc2_d_nc3_the_existing_authorization_still_says_no(self) -> None:
        # A demand reaching the runtime does not reach the world: the pre-existing gate
        # refuses a write and a command on its own authority terms. Note what this does NOT
        # claim -- `authorize` ignores TaskSpec.allowed_paths (tools.py:414-415), which is
        # why the off-path decision below is the verifier's, not the runtime's.
        runtime = ToolRuntime(self.root, allow_writes=False, allow_commands=False)
        for name, args in (
            ("apply_patch", {"changes": [{"op": "create", "path": "x", "content": "a\n"}]}),
            ("run_command", {"argv": [sys.executable, "-c", "print(1)"]}),
        ):
            with self.subTest(tool=name):
                self.assertEqual(runtime.authorize(name, args).status, ObservationStatus.DENIED)


class ExecutedActionTests(unittest.TestCase):
    """The demand really reaches the runtime, through the one call path that exists."""

    def setUp(self) -> None:
        self.fixture_scope = DisposableFixtureScope()
        self.addCleanup(self.fixture_scope.close)
        # Keep the state DB outside the workspace while both remain in this test's
        # opaque temporary tree.
        self.state_dir = self.fixture_scope.root / "state"
        self.state_dir.mkdir()
        self.root = self.fixture_scope.root / "repo"
        self.root.mkdir()
        (self.root / "README.md").write_text("fixture\n", encoding="utf-8")
        self.calls: list[tuple[str, dict]] = []

        outer = self

        class Recording(ToolRuntime):
            def call(self, name, args, **kwargs):
                outer.calls.append((name, dict(args)))
                return super().call(name, args, **kwargs)

        self.runtime_class = Recording

    def run_case(self, *, decisions, budget=None, allow_commands=False):
        store = StateStore(self.state_dir / "state.sqlite3")
        self.addCleanup(store.close)
        provider = ScriptedActor(decisions)
        runner = AgentRunner(
            provider=self.fixture_scope.bind_provider(provider),
            runtime=self.runtime_class(self.root, allow_commands=allow_commands, allow_writes=True),
            store=store,
            fixture_scope=self.fixture_scope,
        )
        result = runner.run(spec_for(str(self.root), **({} if budget is None else {"budget": budget})))
        return result, runner

    def names(self) -> list[str]:
        return [name for name, _args in self.calls]

    def test_d_nc1_d_nc8_a_changed_file_is_re_observed_before_the_verdict(self) -> None:
        self.run_case(decisions=[patch(), finish(ref=f"file:{TARGET}")])
        self.assertIn(("read_file", {"path": TARGET}), self.calls)
        self.assertLess(self.names().index("apply_patch"), max(i for i, name in enumerate(self.names()) if name == "read_file"))

    def test_an_obligation_never_enters_the_declared_check_ledger(self) -> None:
        # INV-4: a derived demand is not a twelfth gate, and it is not a route into the
        # Tests Gate, whose only input is the declared-check execution truth.
        self.run_case(decisions=[patch(), finish(ref=f"file:{TARGET}")])
        self.assertNotIn("run_tests", self.names())

    def test_a_probe_demand_runs_no_command_without_the_operators_grant(self) -> None:
        self.run_case(decisions=[patch(), finish(ref=f"file:{TARGET}")])
        self.assertNotIn("run_command", self.names())

    def test_d_nc11_an_exhausted_budget_buys_no_obligation_action(self) -> None:
        # §5.10: there is no second ledger an obligation can pay itself out of, so a run that
        # has spent its calls cannot spend one on a demand.
        self.run_case(decisions=[patch(), finish(ref=f"file:{TARGET}")], budget=Budget(max_tool_calls=1))
        self.assertEqual(self.names().count("read_file"), 0)

    def test_d_nc5_a_demands_wording_becomes_no_evidence(self) -> None:
        result, runner = self.run_case(
            decisions=[patch(), finish(ref="re-observe the file this run changed")],
        )
        self.assertNotEqual(result.terminal_status, "DONE")
        self.assertNotEqual(runner._last_report.conclusion, VerificationConclusion.PASS)

    def test_a_reobservation_restores_coverage_but_not_the_verdict(self) -> None:
        # §6.4 is the point of the phase. Earning a fresh look at the changed artifact can
        # clear an evidence gap, and still cannot supply the semantic anchor the Final Goal
        # Gate demands. The roster stays at eleven gates and the verdict stays the verifier's.
        _result, runner = self.run_case(decisions=[patch(), finish(ref=f"file:{TARGET}")])
        report = runner._last_report
        self.assertEqual(len(report.gates), 11)
        self.assertEqual(report.blocking_items, ["semantic-proof:C1"])
        self.assertNotEqual(report.conclusion, VerificationConclusion.PASS)


class ExistingAuthorityStillJudgesTests(unittest.TestCase):
    """§6.2: a command is only as harmless as the command; the old rules still decide."""

    def test_d_nc4_the_destructive_rule_still_reads_a_mutating_probe(self) -> None:
        self.assertIsNotNone(RuleVerifier._destructive_reason(["del", "/f", TARGET]))
        self.assertIsNone(RuleVerifier._destructive_reason([sys.executable, "-c", "print(1)"]))

    def test_d_nc7_an_obligation_cannot_reach_admissibility_at_all(self) -> None:
        # INV-5: freshness and validity are decided once, centrally. The strongest form of
        # that guard is that this module cannot even ask -- no verifier, no validity, no binder.
        source = (Path(__file__).resolve().parents[1] / "src" / "veritas" / "obligations.py").read_text(encoding="utf-8")
        for forbidden in ("verifier", "evidence_validity", "EvidenceRecord", "state", "store", "runner"):
            self.assertNotIn(f"from .{forbidden}", source)
            self.assertNotIn(f"import {forbidden}", source)


class EvidenceEvictionTests(unittest.TestCase):
    """D-NC9: a demand's own re-observation may ADD a徵, never REPLACE one.

    The binder resolves a cited ``file:`` reference to the newest matching
    observation, which is the right rule for freshness. A revalidation demand
    reads the file this very run patched, so its read is always newer than the
    patch -- and a criterion whose declared method is ``apply_patch`` was left
    holding a ``read_file`` as its only evidence. That is not a demand failing to
    prove something; it is a demand erasing the proof it was raised to re-check,
    and it is the difference between P4-D narrowing proof and P4-D destroying it.
    """

    def setUp(self) -> None:
        self.fixture_scope = DisposableFixtureScope()
        self.addCleanup(self.fixture_scope.close)
        self.state_dir = self.fixture_scope.root / "state"
        self.state_dir.mkdir()
        self.root = self.fixture_scope.root / "repo"
        self.root.mkdir()
        (self.root / "README.md").write_text("fixture\n", encoding="utf-8")
        self.calls: list[str] = []

        outer = self

        class Recording(ToolRuntime):
            def call(self, name, args, **kwargs):
                outer.calls.append(name)
                return super().call(name, args, **kwargs)

        self.runtime_class = Recording

    def verify(self, method: str):
        spec = spec_for(
            str(self.root),
            success_conditions=[
                Criterion(
                    criterion_id="C1",
                    description="the module still parses",
                    evidence_method=method,
                    evidence_paths=[TARGET],
                )
            ],
            verification_plan=[],
        )
        store = StateStore(self.state_dir / "state.sqlite3")
        self.addCleanup(store.close)
        provider = ScriptedActor([patch(), finish(ref=f"file:{TARGET}")])
        runner = AgentRunner(
            provider=self.fixture_scope.bind_provider(provider),
            runtime=self.runtime_class(self.root, allow_writes=True),
            store=store,
            fixture_scope=self.fixture_scope,
        )
        runner.run(spec)
        report = runner._last_report
        sources = {record.source for record in report.evidence_records if record.criterion_id == "C1"}
        return report, sources

    def test_the_revalidation_read_really_happened_after_the_patch(self) -> None:
        # The premise of the two controls below: the demand reached the runtime, so
        # a newer-than-the-patch observation genuinely existed to be bound.
        self.verify("apply_patch")
        self.assertIn("read_file", self.calls)
        self.assertLess(self.calls.index("apply_patch"), len(self.calls) - 1)

    def test_a_newer_read_does_not_replace_the_patch_the_name_asks_for(self) -> None:
        report, sources = self.verify("apply_patch")
        self.assertEqual({"apply_patch"}, sources)
        self.assertNotIn("evidence-method:C1", report.blocking_items)

    def test_a_criterion_that_asks_for_a_read_still_gets_the_newest_read(self) -> None:
        # Known-good: the exception must not hard-code "prefer the patch". A method
        # that names a read still resolves to the read, newest-match intact.
        _report, sources = self.verify("read_file")
        self.assertIn("read_file", sources)

    def test_nothing_is_invented_when_only_a_mismatched_observation_exists(self) -> None:
        # Fail-closed is unchanged: with no matching observation at all, the binder
        # still binds the newest one and the Intent Gate still refuses it.
        report, sources = self.verify("run_tests")
        self.assertNotIn("run_tests", sources)
        self.assertIn("evidence-method:C1", report.blocking_items)


if __name__ == "__main__":
    unittest.main()

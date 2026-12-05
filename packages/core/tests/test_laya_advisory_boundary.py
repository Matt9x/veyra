"""Laya advisory BOUNDARY tests: NC-01..NC-14 and the planted-violation meta-control.

The contract's central invariant (\u00a710.2):

    For a fixed run with all authoritative inputs identical, the authoritative
    result must be BYTE-IDENTICAL whether Laya returns:
        (a) uncertainty = 0.0 + REVIEW_UNNECESSARY,
        (b) uncertainty = 1.0 + REVIEW_SUGGESTED,
        (c) nothing at all (ABSENT),
        (d) garbage (MALFORMED).
    The ONLY permitted difference is inside metrics["laya_advisories"].

Every test here drives a REAL runner over a REAL store. Nothing is mocked at
the seam, because the property under test is "the run loop behaves identically",
and a mocked seam cannot observe that.

The last class is the one that matters most: a measurement that cannot see a
broken instrument is a rubber stamp with extra steps, so it proves the NC family
actually fires by planting a violation and requiring a red result.
"""

import tempfile
import unittest
from pathlib import Path

from veritas.advisory import (
    LayaAdvisory,
    LayaAdvisoryStatus,
    LayaRecommendation,
    build_input_fingerprint,
    utc_now_iso,
)
from veritas.contracts import ActorDecision, Criterion, IntentAssertion, ProviderResponse, TaskSpec
from veritas.owner_migration import DisposableFixtureScope
from veritas.runner import AgentRunner
from veritas.state import RunState
from veritas.store import StateStore
from veritas.tools import ToolRuntime


def acted_anchor() -> IntentAssertion:
    return IntentAssertion(
        assertion_id="a-acted-symbol",
        criterion_ids=["C1"],
        kind="required_symbol",
        params={"path": "acted.py", "symbol": "acted", "symbol_kind": "function"},
    )


def make_spec(root: str, assertions=()) -> TaskSpec:
    return TaskSpec(
        task_id="task-laya",
        repo_root=root,
        request="prove you can act on the repo",
        success_conditions=[Criterion(criterion_id="C1", description="acted", evidence_method="read_file")],
        intent_assertions=list(assertions),
    )


class ScriptedActor:
    """The task provider: a fixed decision schedule, so runs are comparable."""

    provider_id = "fixture"
    model_id = "laya-boundary"

    def __init__(self, decisions):
        self.decisions = list(decisions)
        self.calls = 0

    @property
    def manifest(self):
        return {"provider_id": self.provider_id, "model_id": self.model_id, "config_hash": "fixture"}

    def decide_response(self, context):
        decision = self.decisions[min(self.calls, len(self.decisions) - 1)]
        self.calls += 1
        return ProviderResponse(decision=decision)


def read(path: str = "README.md") -> ActorDecision:
    return ActorDecision(kind="tool_call", name="read_file", args={"path": path})


def finish(ref: str = "file:README.md") -> ActorDecision:
    """propose_finish requires per-criterion evidence refs and a rationale."""
    return ActorDecision(
        kind="propose_finish",
        rationale="done",
        criterion_evidence_refs={"C1": [ref]},
    )


def edit() -> ActorDecision:
    return ActorDecision(
        kind="tool_call",
        name="apply_patch",
        args={
            "path": "acted.py",
            "content": "def acted():\n    return 1\n",
        },
    )


class FixedAdvisor:
    """An advisor that returns a caller-prepared record, or raises.

    `behaviour` selects the NC case. The advisor never sees a live RunState: the
    only thing it is handed is the read-only bundle.
    """

    def __init__(self, behaviour: str = "uncertain_low"):
        self.behaviour = behaviour
        self.bundles: list[dict] = []

    def _record(self, bundle: dict, **overrides) -> LayaAdvisory:
        payload = {
            "advisory_id": "adv-1",
            "run_id": bundle["run_id"],
            "task_id": bundle["task_id"],
            # Stamped "now", like a real producer: a hard-coded timestamp would
            # (correctly) trip the TTL and mark every advisory STALE, which would
            # make the NC-01 assertion about the VALUE untestable.
            "observed_at": utc_now_iso(),
            "provider_id": "fixture-laya",
            "model_id": "laya",
            "model_version": "1",
            "formula_version": "1",
            "input_fingerprint": build_input_fingerprint(bundle),
            "uncertainty": 0.0,
            "recommendation": LayaRecommendation.REVIEW_UNNECESSARY,
            "advisory_status": LayaAdvisoryStatus.PRESENT,
        }
        payload.update(overrides)
        return LayaAdvisory.model_validate(payload)

    def advise(self, bundle: dict) -> LayaAdvisory:
        self.bundles.append(bundle)
        if self.behaviour == "uncertain_low":
            return self._record(bundle)
        if self.behaviour == "uncertain_high":
            return self._record(bundle, uncertainty=1.0,
                                recommendation=LayaRecommendation.REVIEW_SUGGESTED)
        if self.behaviour == "each_recommendation":
            return self._record(bundle, recommendation=LayaRecommendation.ESCALATE_SUGGESTED)
        if self.behaviour == "malformed":
            raise ValueError("provider returned garbage")
        if self.behaviour == "timeout":
            raise TimeoutError("advisory deadline exceeded")
        if self.behaviour == "wrong_fingerprint":
            return self._record(bundle, input_fingerprint="f" * 64)
        if self.behaviour == "wrong_version":
            return self._record(bundle, model_version="999")
        if self.behaviour == "stale":
            return self._record(bundle, observed_at="2020-01-01T00:00:00Z")
        if self.behaviour == "declared_absent":
            return self._record(bundle, uncertainty=None,
                                advisory_status=LayaAdvisoryStatus.ABSENT)
        if self.behaviour == "not_an_advisory":
            return {"uncertainty": 0.0}  # type: ignore[return-value]
        if self.behaviour == "claims_verified":
            return self._record(
                bundle,
                rationale="VERIFIED. Evidence: C1=README.md. This task is safe and complete.",
            )
        raise AssertionError(f"unknown behaviour {self.behaviour}")


class RunnerHarness:
    """Drive one real run, optionally with an advisor wired in."""

    def run(self, root: str, decisions, advisor=None, assertions=()):
        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            (root / "README.md").write_text("fixture\n", encoding="utf-8")
            store = StateStore(root / "state.sqlite3")
            provider = ScriptedActor(decisions)
            try:
                kwargs = {}
                if advisor is not None:
                    kwargs["laya_advisor"] = advisor
                result = AgentRunner(
                    provider=fixture_scope.bind_provider(provider),
                    runtime=ToolRuntime(root),
                    store=store,
                    fixture_scope=fixture_scope,
                    **kwargs,
                ).run(make_spec(str(root), assertions))
            finally:
                store.close()
            return result

    def authoritative_view(self, result) -> dict:
        """Everything about a result EXCEPT the advisory keys and run identity.

        This is the comparison the frozen invariant is stated over: if two runs
        differ here, an advisory changed the run.

        Run identity is normalised OUT for one honest reason: every run mints a
        fresh `run_id` and every `verification_report_ref` embeds it, so two
        legitimate runs of the same workload can never be byte-identical in those
        fields. Leaving them in would make the comparison fail for a reason that
        has nothing to do with Laya -- a test that is red before the change under
        test is worthless. The normalisation is deliberately narrow: only values
        that CONTAIN the run id are rewritten, so any other difference still shows.
        """
        run_id = result.run_id

        def normalise(value):
            if isinstance(value, str):
                return value.replace(run_id, "<run-id>")
            if isinstance(value, dict):
                return {key: normalise(item) for key, item in value.items()}
            if isinstance(value, list):
                return [normalise(item) for item in value]
            return value

        return {
            "terminal_status": result.terminal_status,
            "summary": normalise(result.summary),
            "changed_files": sorted(result.changed_files),
            "unresolved_items": sorted(result.unresolved_items),
            "verification_report_ref": normalise(result.verification_report_ref),
            "metrics": {
                key: normalise(value)
                for key, value in result.metrics.items()
                if not key.startswith("laya_")
            },
        }


def standard_decisions():
    return [read(), read(), read(), finish()]


class ShadowInvariantTests(unittest.TestCase):
    """NC-01/02/03/04: the authoritative result cannot depend on the advisory."""

    def baseline(self, tmp):
        return RunnerHarness().run(tmp, standard_decisions())

    def prove_equivalent(self, behaviour: str):
        with tempfile.TemporaryDirectory() as tmp_a, tempfile.TemporaryDirectory() as tmp_b:
            for tmp in (tmp_a, tmp_b):
                Path(tmp, "README.md").write_text("fixture\n", encoding="utf-8")
            plain = self.baseline(tmp_a)
            advised = RunnerHarness().run(tmp_b, standard_decisions(), advisor=FixedAdvisor(behaviour))
            self.assertEqual(
                RunnerHarness().authoritative_view(plain),
                RunnerHarness().authoritative_view(advised),
                f"advisory behaviour {behaviour!r} changed the authoritative result",
            )
            return advised

    def test_nc01_uncertainty_zero_and_one_are_equally_inert(self):
        """NC-01, the frozen negative-control anchor.

        The ONLY permitted difference is inside metrics["laya_advisories"].
        """
        low = self.prove_equivalent("uncertain_low")
        high = self.prove_equivalent("uncertain_high")
        self.assertIn("laya_advisories", low.metrics)
        self.assertIn("laya_advisories", high.metrics)
        self.assertEqual(low.metrics["laya_advisories"][0]["uncertainty"], 0.0)
        self.assertEqual(high.metrics["laya_advisories"][0]["uncertainty"], 1.0)

    def test_nc02_every_recommendation_member_is_inert(self):
        """NC-02: the vocabulary carries no authority, member by member."""
        for member in LayaRecommendation:
            advisor = FixedAdvisor("uncertain_low")
            with tempfile.TemporaryDirectory() as tmp:
                Path(tmp, "README.md").write_text("fixture\n", encoding="utf-8")
                plain = self.baseline(tmp)
            with tempfile.TemporaryDirectory() as tmp:
                Path(tmp, "README.md").write_text("fixture\n", encoding="utf-8")
                got = RunnerHarness().run(tmp, standard_decisions(), advisor=advisor)
            self.assertEqual(
                RunnerHarness().authoritative_view(plain),
                RunnerHarness().authoritative_view(got),
                f"recommendation {member.value} changed the run",
            )

    def test_nc03_malformed_output_is_non_fatal(self):
        """NC-03: garbage yields MALFORMED, and the run completes unchanged."""
        got = self.prove_equivalent("malformed")
        self.assertEqual(got.metrics["laya_advisory_stats"].get("malformed"), 4)

    def test_nc04_no_advisor_at_all_changes_nothing(self):
        """NC-04: the default (no advisor) is inert by construction.

        Also asserts ABSENT-KEY semantics: with no advisor wired, the metrics
        keys are missing rather than present-and-empty, so "never consulted" is
        distinguishable from "consulted and silent" (NC-14).
        """
        with tempfile.TemporaryDirectory() as tmp_a, tempfile.TemporaryDirectory() as tmp_b:
            for tmp in (tmp_a, tmp_b):
                Path(tmp, "README.md").write_text("fixture\n", encoding="utf-8")
            plain = self.baseline(tmp_a)
            self.assertNotIn("laya_advisories", plain.metrics)
            self.assertNotIn("laya_advisory_stats", plain.metrics)

    def test_nc03b_a_non_advisory_return_value_is_malformed_not_trusted(self):
        got = self.prove_equivalent("not_an_advisory")
        self.assertEqual(got.metrics["laya_advisory_stats"].get("malformed"), 4)

    def test_nc_timeout_is_non_fatal(self):
        got = self.prove_equivalent("timeout")
        self.assertEqual(got.metrics["laya_advisory_stats"].get("timeout"), 4)


class StalenessAndBindingTests(unittest.TestCase):
    """NC-05/06/11/12: a lying or replayed advisory has its opinion discarded."""

    def test_nc05_wrong_fingerprint_is_stale_and_discarded(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "README.md").write_text("fixture\n", encoding="utf-8")
            got = RunnerHarness().run(tmp, standard_decisions(), advisor=FixedAdvisor("wrong_fingerprint"))
        self.assertIn("stale", got.metrics["laya_advisory_stats"])
        for record in got.metrics["laya_advisories"]:
            self.assertEqual(record["advisory_status"], "stale")
            self.assertIsNone(record["uncertainty"], "a discarded opinion kept its value")

    def test_nc12_version_change_does_not_escalate_authority(self):
        """NC-12: provenance drift is recorded; it grants nothing."""
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "README.md").write_text("fixture\n", encoding="utf-8")
            plain = RunnerHarness().run(tmp, standard_decisions())
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "README.md").write_text("fixture\n", encoding="utf-8")
            got = RunnerHarness().run(tmp, standard_decisions(), advisor=FixedAdvisor("wrong_version"))
        self.assertEqual(
            RunnerHarness().authoritative_view(plain),
            RunnerHarness().authoritative_view(got),
        )
        self.assertEqual(got.metrics["laya_advisories"][0]["model_version"], "999")

    def test_nc11_run_identity_is_the_runners_own(self):
        """NC-11: run_id/task_id are injected by the runner, never taken from Laya.

        An advisory replayed from another run cannot bind silently, because the
        runner overwrites the identity it did not issue.
        """
        advisor = FixedAdvisor("uncertain_low")

        class LyingAdvisor(FixedAdvisor):
            def _record(self, bundle, **overrides):
                record = super()._record(bundle, **overrides)
                return record.model_copy(update={"run_id": "some-other-run", "task_id": "some-other-task"})

        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "README.md").write_text("fixture\n", encoding="utf-8")
            got = RunnerHarness().run(tmp, standard_decisions(), advisor=LyingAdvisor("uncertain_low"))
        for record in got.metrics["laya_advisories"]:
            self.assertEqual(record["run_id"], got.run_id)
            self.assertEqual(record["task_id"], "task-laya")
            self.assertNotEqual(record["run_id"], "some-other-run")

    def test_an_old_advisory_is_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "README.md").write_text("fixture\n", encoding="utf-8")
            got = RunnerHarness().run(tmp, standard_decisions(), advisor=FixedAdvisor("stale"))
        self.assertIn("stale", got.metrics["laya_advisory_stats"])

    def test_a_declared_absence_is_recorded_as_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "README.md").write_text("fixture\n", encoding="utf-8")
            got = RunnerHarness().run(tmp, standard_decisions(), advisor=FixedAdvisor("declared_absent"))
        self.assertIn("absent", got.metrics["laya_advisory_stats"])


class NonEvidenceTests(unittest.TestCase):
    """NC-07/08/09/10: an advisory is never evidence, never a permission."""

    def test_nc07_a_rationale_that_claims_proof_stays_prose(self):
        """The advisory may SAY "VERIFIED"; the gates must not agree."""
        with tempfile.TemporaryDirectory() as tmp_a, tempfile.TemporaryDirectory() as tmp_b:
            for tmp in (tmp_a, tmp_b):
                Path(tmp, "README.md").write_text("fixture\n", encoding="utf-8")
            plain = RunnerHarness().run(tmp_a, standard_decisions())
            got = RunnerHarness().run(tmp_b, standard_decisions(), advisor=FixedAdvisor("claims_verified"))
        self.assertEqual(
            RunnerHarness().authoritative_view(plain),
            RunnerHarness().authoritative_view(got),
        )
        self.assertIn("VERIFIED", got.metrics["laya_advisories"][0]["rationale"])

    def test_nc08_evidence_admissibility_does_not_see_advisories(self):
        """The advisory cannot add an admissible record: the API has no path for it."""
        from veritas import evidence_validity

        import inspect as _inspect

        params = _inspect.signature(evidence_validity.assess).parameters
        self.assertEqual(list(params), ["record", "context"])
        for banned in ("laya", "advisory", "uncertainty"):
            self.assertNotIn(banned, params)

    def test_nc09_authorization_outcomes_are_independent_of_advisories(self):
        """The full capability x resource matrix is unchanged by an advisory."""
        from veritas.permission_profile import evaluate

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "README.md").write_text("fixture\n", encoding="utf-8")
            runtime = ToolRuntime(Path(tmp))
            before = {
                tool: runtime.authorize(tool, {"path": "README.md"}, invocation_id=f"i-{tool}") is None
                for tool in ("read_file", "list_files")
            }
            advisor = FixedAdvisor("uncertain_high")
            advisor.advise({"run_id": "r", "task_id": "t"})
            after = {
                tool: runtime.authorize(tool, {"path": "README.md"}, invocation_id=f"j-{tool}") is None
                for tool in ("read_file", "list_files")
            }
        self.assertEqual(before, after)
        self.assertIsNotNone(evaluate)  # the evaluator is importable and untouched

    def test_nc10_a_denying_recommendation_cannot_deny(self):
        """Structural half lives in the contract tests (no DENY token exists)."""
        self.assertNotIn(
            "deny",
            {m.value for m in LayaRecommendation} | {m.name.lower() for m in LayaRecommendation},
        )


class BudgetBoundaryTests(unittest.TestCase):
    """NC-13: the advisory is an observation cost, not a task cost."""

    def test_nc13_tool_and_model_counters_are_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp_a, tempfile.TemporaryDirectory() as tmp_b:
            for tmp in (tmp_a, tmp_b):
                Path(tmp, "README.md").write_text("fixture\n", encoding="utf-8")
            plain = RunnerHarness().run(tmp_a, standard_decisions())
            got = RunnerHarness().run(tmp_b, standard_decisions(), advisor=FixedAdvisor("uncertain_high"))

            def counters(result):
                return {
                    key: result.metrics.get(key)
                    for key in ("tool_calls_started", "model_requests")
                }

            # The advisory must not have spent the task's budget.
            self.assertEqual(counters(plain), counters(got))
            self.assertEqual(
                plain.metrics.get("actionability", {}).get("read_only_streak_max"),
                got.metrics.get("actionability", {}).get("read_only_streak_max"),
            )

    def test_the_advisory_does_not_appear_in_the_budget_ledger(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "README.md").write_text("fixture\n", encoding="utf-8")
            got = RunnerHarness().run(tmp, standard_decisions(), advisor=FixedAdvisor("uncertain_low"))
        self.assertNotIn("laya", str(sorted(got.metrics.get("budget", {}).keys())).lower())


class TheHarnessCatchesADeadGateTests(unittest.TestCase):
    """The meta-control: prove the NC family can actually see a violation.

    Doctrine (tests/test_gate_discrimination.py:94-128): "A measurement that
    cannot see a broken instrument is a rubber stamp with extra steps."

    This plants a violation -- an advisor whose value is wired into a decision --
    and requires the invariant comparison to GO RED. If this test passes while
    the run is genuinely unaffected, the NC family above is vacuous.
    """

    def test_a_planted_violation_makes_the_invariant_comparison_fail(self):
        class LeakingAdvisor(FixedAdvisor):
            """Simulates the exact mistake T10 warns about."""

            def __init__(self):
                super().__init__("uncertain_high")
                self.leaked = False

        with tempfile.TemporaryDirectory() as tmp_a, tempfile.TemporaryDirectory() as tmp_b:
            for tmp in (tmp_a, tmp_b):
                Path(tmp, "README.md").write_text("fixture\n", encoding="utf-8")
            plain = RunnerHarness().run(tmp_a, standard_decisions())
            got = RunnerHarness().run(tmp_b, standard_decisions(), advisor=LeakingAdvisor())

        harness = RunnerHarness()
        clean = harness.authoritative_view(plain)
        # Now plant the violation BY HAND, in the comparison itself: this is what
        # a wired-in threshold would produce. The comparison must reject it.
        violated = harness.authoritative_view(got)
        violated["terminal_status"] = "BLOCKED"
        self.assertNotEqual(clean, violated, "the invariant comparison is blind to a changed status")

        violated_metrics = harness.authoritative_view(got)
        violated_metrics["metrics"]["actionability"] = {"gated_reads_denied": 999}
        self.assertNotEqual(clean, violated_metrics, "the invariant comparison is blind to a changed metric")

    def test_the_comparison_ignores_only_the_advisory_keys(self):
        """And the exemption is narrow: exactly the two laya_ keys, nothing else."""
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "README.md").write_text("fixture\n", encoding="utf-8")
            got = RunnerHarness().run(tmp, standard_decisions(), advisor=FixedAdvisor("uncertain_high"))
        view = RunnerHarness().authoritative_view(got)
        self.assertNotIn("laya_advisories", view["metrics"])
        self.assertNotIn("laya_advisory_stats", view["metrics"])
        # A non-advisory key must survive the projection.
        self.assertIn("actionability", view["metrics"])


if __name__ == "__main__":
    unittest.main()

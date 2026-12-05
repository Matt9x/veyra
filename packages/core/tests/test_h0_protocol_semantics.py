"""H0 locks -- consecutive vs lifetime provider protocol-error semantics.

`max_consecutive_format_errors` must mean what it says: a run blocks on a run of
*consecutive* provider response-contract failures, not on a lifetime total. A
fully valid ActorDecision proves the provider protocol has recovered, so the
consecutive streak clears immediately -- tool outcomes are irrelevant to it.

The lifetime counter is kept separately and only ever feeds telemetry.
"""

import unittest

from veritas.contracts import ActorDecision, Criterion, ProviderResponse, TaskSpec
from veritas.provider import ProviderError
from veritas.owner_migration import DisposableFixtureScope
from veritas.runner import AgentRunner
from veritas.store import StateStore
from veritas.tools import ToolRuntime

MAX_CONSECUTIVE = 5


class ScriptedProtocolProvider:
    """Emits a scripted sequence of protocol outcomes.

    "bad"      -> ProviderError(response_contract): a provider format failure
    "ok"       -> a valid ActorDecision whose tool call SUCCEEDS
    "toolfail" -> a valid ActorDecision whose tool call FAILS (unique path each
                  time, so the repeated-failure guard is not what ends the run)
    "ask"      -> a valid request_input ActorDecision (clean terminal)
    """

    provider_id = "fixture"
    model_id = "h0-fixture"

    def __init__(self, script: list[str]):
        self.script = list(script)
        self.calls = 0

    @property
    def manifest(self):
        return {"provider_id": self.provider_id, "model_id": self.model_id, "config_hash": "fixture"}

    def decide_response(self, context: str) -> ProviderResponse:
        step = self.script[min(self.calls, len(self.script) - 1)]
        index = self.calls
        self.calls += 1
        if step == "bad":
            raise ProviderError(
                "provider response contract error CONFLICT",
                error_class="response_contract",
                safe_retry_metadata={"protocol_outcome": "CONFLICT"},
            )
        if step == "ok":
            return ProviderResponse(decision=ActorDecision(kind="tool_call", name="read_file", args={"path": "README.md"}))
        if step == "toolfail":
            return ProviderResponse(decision=ActorDecision(kind="tool_call", name="read_file", args={"path": f"missing-{index}.txt"}))
        return ProviderResponse(decision=ActorDecision(kind="request_input", question="stop here?"))


def run_script(script: list[str], *, max_consecutive: int = MAX_CONSECUTIVE) -> dict:
    with DisposableFixtureScope() as fixture_scope:
        root = fixture_scope.root
        (root / "README.md").write_text("fixture\n", encoding="utf-8")
        spec = TaskSpec(
            task_id="h0",
            repo_root=str(root),
            request="exercise provider protocol semantics",
            success_conditions=[Criterion(criterion_id="C1", description="d", evidence_method="read_file")],
            budget={"max_consecutive_format_errors": max_consecutive, "max_tool_calls": 60, "max_model_requests": 60},
        )
        store = StateStore(root / "state.sqlite3")
        provider = ScriptedProtocolProvider(script)
        try:
            runner = AgentRunner(
                provider=fixture_scope.bind_provider(provider),
                runtime=ToolRuntime(root),
                store=store,
                fixture_scope=fixture_scope,
            )
            result = runner.run(spec)
            metrics = dict(result.metrics)
        finally:
            store.close()
    return {
        "terminal": result.terminal_status,
        "summary": result.summary,
        "protocol": metrics.get("protocol_reliability", {}),
    }


class IntermittentDriftTests(unittest.TestCase):
    def test_intermittent_drift_never_blocks(self):
        # bad bad valid / bad bad valid / bad bad  -> never 3 in a row
        result = run_script(["bad", "bad", "ok", "bad", "bad", "ok", "bad", "bad", "ask"])
        self.assertNotEqual(result["terminal"], "BLOCKED", result["summary"])
        self.assertEqual(result["protocol"]["max_consecutive_format_errors_seen"], 2)
        self.assertEqual(result["protocol"]["total_protocol_errors"], 6)
        self.assertGreaterEqual(result["protocol"]["format_error_resets"], 2)


class ConsecutiveFailureTests(unittest.TestCase):
    def test_six_truly_consecutive_failures_still_block(self):
        result = run_script(["bad"] * 6)
        self.assertEqual(result["terminal"], "BLOCKED")
        self.assertIn("contract error", result["summary"])
        self.assertEqual(result["protocol"]["total_protocol_errors"], 6)
        self.assertEqual(result["protocol"]["max_consecutive_format_errors_seen"], MAX_CONSECUTIVE)

    def test_exactly_the_budget_survives_and_one_more_blocks(self):
        survives = run_script(["bad"] * MAX_CONSECUTIVE + ["ask"])
        self.assertNotEqual(survives["terminal"], "BLOCKED", survives["summary"])
        self.assertEqual(survives["protocol"]["max_consecutive_format_errors_seen"], MAX_CONSECUTIVE)

        blocks = run_script(["bad"] * (MAX_CONSECUTIVE + 1))
        self.assertEqual(blocks["terminal"], "BLOCKED")


class ResetSemanticsTests(unittest.TestCase):
    def test_valid_decision_resets_the_streak(self):
        result = run_script(["bad", "bad", "ask"])
        self.assertNotEqual(result["terminal"], "BLOCKED")
        self.assertEqual(result["protocol"]["max_consecutive_format_errors_seen"], 2)

    def test_a_failed_tool_after_a_valid_decision_still_resets(self):
        # bad -> valid decision -> TOOL FAILS -> bad
        # The tool failure is a tool result, not provider format drift, so the
        # second "bad" must count as consecutive = 1, not 2.
        result = run_script(["bad", "toolfail", "bad", "ask"])
        self.assertEqual(result["protocol"]["max_consecutive_format_errors_seen"], 1)
        self.assertEqual(result["protocol"]["total_protocol_errors"], 2)

    def test_lifetime_telemetry_stays_cumulative_across_resets(self):
        # bad valid bad valid bad -> three lifetime failures, never consecutive
        result = run_script(["bad", "ok", "bad", "ok", "bad", "ask"])
        self.assertEqual(result["protocol"]["total_protocol_errors"], 3)
        self.assertEqual(result["protocol"]["max_consecutive_format_errors_seen"], 1)
        self.assertNotEqual(result["terminal"], "BLOCKED")

    def test_the_two_counters_are_separate_variables(self):
        # Four lifetime failures, never more than one consecutive: the lifetime
        # total must be strictly greater than the consecutive streak.
        result = run_script(["bad", "ok", "bad", "ok", "bad", "ok", "bad", "ask"])
        self.assertEqual(result["protocol"]["total_protocol_errors"], 4)
        self.assertEqual(result["protocol"]["max_consecutive_format_errors_seen"], 1)
        self.assertGreater(
            result["protocol"]["total_protocol_errors"],
            result["protocol"]["max_consecutive_format_errors_seen"],
        )

    def test_budget_is_reported_alongside_the_counters(self):
        result = run_script(["bad", "ask"])
        self.assertEqual(result["protocol"]["max_consecutive_format_errors_budget"], MAX_CONSECUTIVE)


if __name__ == "__main__":
    unittest.main()

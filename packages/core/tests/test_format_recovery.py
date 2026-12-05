import unittest

from veritas.contracts import ActorDecision, Criterion, ProviderResponse, TaskSpec
from veritas.owner_migration import DisposableFixtureScope
from veritas.provider import ProviderError
from veritas.runner import AgentRunner
from veritas.store import StateStore
from veritas.tools import ToolRuntime


class _FormatRecoveryProvider:
    provider_id = "fixture"
    model_id = "format-recovery"

    def __init__(self):
        self.calls = 0

    @property
    def manifest(self):
        return {"provider_id": self.provider_id, "model_id": self.model_id, "config_hash": "fixture"}

    def decide_response(self, context):
        self.calls += 1
        if self.calls == 1:
            raise ProviderError("bad shape", error_class="response_contract")
        if self.calls == 2:
            return ProviderResponse(decision=ActorDecision(kind="tool_call", name="read_file", args={"path": "README.md"}))
        return ProviderResponse(decision=ActorDecision(kind="propose_finish", criterion_evidence_refs={"C1": ["file:README.md"]}, rationale="read evidence"))


class FormatRecoveryTests(unittest.TestCase):
    def test_format_error_is_fed_back_before_blocking(self):
        with DisposableFixtureScope() as fixture_scope:
            root = fixture_scope.root
            (root / "README.md").write_text("fixture\n", encoding="utf-8")
            spec = TaskSpec(
                task_id="format-recovery",
                repo_root=str(root),
                request="read README",
                success_conditions=[Criterion(criterion_id="C1", description="read", evidence_method="read_file")],
            )
            store = StateStore(root / "state.sqlite3")
            provider = _FormatRecoveryProvider()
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


if __name__ == "__main__":
    unittest.main()

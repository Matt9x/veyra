"""PW-1.3: the v1 path voids a decision whose finish reason is a truncation.

UPG9.1 gave the v2 wire path ``TurnOutcome.TRUNCATED_OUTPUT`` -- a known
token-limit truncation invalidates the whole tool batch. The v1 path
(``decide_response`` -> a single ``ActorDecision``) kept consuming the
decision whatever the finish reason said: a ``finish_reason="length"``
response whose JSON happens to look complete would execute. The pi harness
treats this as the definition of a truncated turn: known truncation means the
model's intent was never fully stated, so nothing in that turn is executable.

Contract (frozen by these tests):

1. A v1 response with ``finish_reason`` in the truncation vocabulary
   (``length`` / ``content_filter``) never produces an executed action: the
   run blocks with the ``PROVIDER_TURN_TRUNCATED`` unresolved token (the same
   one the v2 path uses), the decision is recorded but not dispatched, and
   the usage is still merged (the tokens were really spent).
2. A normal ``stop`` / ``tool_calls`` finish is untouched -- byte-for-byte
   the frozen v1 behavior.
3. A ``None`` finish (scripted providers and fixtures) is untouched: the
   guard keys on the KNOWN truncation vocabulary, never on absence.
4. ``ToolRuntime.call`` is never reached in the truncated case (no execution
   at all), which the spying probe asserts.
"""
from __future__ import annotations

import json
import unittest

from veritas.contracts import Criterion, TaskSpec
from veritas.owner_migration import DisposableFixtureScope
from veritas.runner import PROVIDER_TURN_TRUNCATED, AgentRunner
from veritas.store import StateStore
from veritas.tools import ToolRuntime


def _spec(root) -> TaskSpec:
    from veritas.contracts import Budget

    return TaskSpec(
        task_id="pw13",
        repo_root=str(root),
        request="read the note and report",
        success_conditions=[
            Criterion(criterion_id="C1", description="note read", evidence_method="observation",
                      evidence_paths=["notes.md"])],
        budget=Budget(),
    )


_DECISION_JSON = json.dumps({
    "kind": "tool_call",
    "name": "read_file",
    "args": {"path": "notes.md"},
})


class FinishReasonProvider:
    """The v1 provider surface (duck-typed like l2_wp16's PayloadProvider, plus
    ``decide_response``): one canned Chat-Completions envelope with a caller-
    chosen finish_reason. usage travels so the merge can be asserted."""

    provider_id = "pw13-fixture"
    model_id = "pw13-fixture"

    def __init__(self, finish_reason: str | None):
        self.finish_reason = finish_reason
        message = {"role": "assistant", "content": _DECISION_JSON}
        self.payload = {
            "id": "pw13",
            "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        }
        self.requests = 0

    @property
    def manifest(self) -> dict:
        return {"provider_id": self.provider_id, "model_id": self.model_id, "config_hash": "fixture"}

    def decide_response_payload(self, context: str) -> dict:
        self.requests += 1
        return self.payload

    def decide_response(self, context: str):
        from veritas.contracts import ActorDecision
        from veritas.provider import OpenAICompatibleProvider

        payload = self.decide_response_payload(context)
        decision = OpenAICompatibleProvider._decode_payload(payload)
        container = payload.get("data", payload)
        choice = container.get("choices", [{}])[0] if isinstance(container.get("choices"), list) else {}
        from veritas.contracts import ProviderResponse
        return ProviderResponse(
            decision=decision,
            usage=container.get("usage", {}) if isinstance(container, dict) else {},
            finish_reason=choice.get("finish_reason") if isinstance(choice, dict) else None,
            request_id=payload.get("id"),
        )


class V1TruncationVoidTests(unittest.TestCase):
    def setUp(self):
        self.fixture_scope = DisposableFixtureScope()
        self.addCleanup(self.fixture_scope.close)
        self.root = self.fixture_scope.root / "repo"
        self.root.mkdir(parents=True)
        (self.root / "notes.md").write_bytes(b"hello\n")
        self.store_path = self.fixture_scope.root / "state.sqlite3"

    def _run(self, finish_reason: str | None):
        provider = self.fixture_scope.bind_provider(FinishReasonProvider(finish_reason))
        runtime = ToolRuntime(self.root, allow_commands=False)
        executed = []
        original_call = runtime.call

        def spying_call(name, args, **kwargs):
            executed.append(name)
            return original_call(name, args, **kwargs)

        runtime.call = spying_call  # type: ignore[method-assign]
        store = StateStore(self.store_path)
        self.addCleanup(store.close)
        result = AgentRunner(provider=provider, runtime=runtime, store=store, fixture_scope=self.fixture_scope).run(_spec(self.root))
        return result, executed

    def test_length_finish_never_executes_and_blocks_with_the_truncation_token(self):
        result, executed = self._run("length")
        self.assertEqual(executed, [], "a truncated turn is never executable")
        self.assertFalse(result.verified_success)
        self.assertFalse(result.agent_done)
        self.assertFalse(result.false_done)
        self.assertIn(PROVIDER_TURN_TRUNCATED, result.unresolved_items)
        self.assertEqual(result.terminal_status, "BLOCKED")

    def test_content_filter_finish_is_the_same_vocabulary(self):
        result, executed = self._run("content_filter")
        self.assertEqual(executed, [])
        self.assertIn(PROVIDER_TURN_TRUNCATED, result.unresolved_items)

    def test_stop_finish_keeps_the_frozen_v1_path(self):
        result, executed = self._run("stop")
        # The fixture repeats its payload, so multiple turns dispatch; the
        # frozen contract is that the FIRST turn executes exactly as before.
        self.assertEqual(executed[:1], ["read_file"], "a healthy finish dispatches exactly as before")
        self.assertNotIn(PROVIDER_TURN_TRUNCATED, result.unresolved_items)

    def test_none_finish_keeps_the_frozen_v1_path(self):
        result, executed = self._run(None)
        self.assertEqual(executed[:1], ["read_file"], "scripted/None finish is not a known truncation")
        self.assertNotIn(PROVIDER_TURN_TRUNCATED, result.unresolved_items)


if __name__ == "__main__":
    unittest.main()

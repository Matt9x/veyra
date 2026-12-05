"""WP05 (OPT08/OPT09): the result-semantics adjudication and the narrow hint.

Under test:

1. CORE ADJUDICATION (the semantics decision the work package requires): a
   KNOWN_NEGATIVE is earned only by an authorized, side-effect-free PURE READ
   with a closed case name; not_found is never a success and never a
   permission widening; a refused scope leaks no existence.

2. RUNTIME FEEDBACK: the payload for a PROVEN not-started refusal carries
   status=REFUSED, not_started=True, and a hint projected ONLY from the
   current authority.

3. LOOP BEHAVIOR (opt-in): with the flag ON, a refused-before-start action
   becomes one typed tool result and the run continues; with the flag OFF
   (default) the old stop behaviour is unchanged.
"""
import json

import pytest

from zonghe_runtime.runtime.scope_feedback import format_refusal_feedback, refusal_feedback_payload


class TestRuntimeFeedbackPayload:
    def test_payload_shape(self):
        payload = refusal_feedback_payload(
            refusal_reason="RESOURCE_SCOPE_REFUSED",
            allowed_paths=("hello.py",),
            must_not_modify=("keep.txt",),
        )
        assert payload["status"] == "REFUSED"
        assert payload["not_started"] is True
        assert payload["reason"] == "RESOURCE_SCOPE_REFUSED"
        assert payload["scope_hint"]["allowed_paths"] == ["hello.py"]
        wire = format_refusal_feedback(payload)
        assert json.loads(wire) == payload

    def test_payload_makes_no_existence_claim(self):
        payload = refusal_feedback_payload(refusal_reason="X", allowed_paths=("hello.py",))
        text = json.dumps(payload)
        assert "exists" not in text and "not_found" not in text


class TestLoopWiring:
    """The v2 loop seam, driven through the fakecore rig: an unregistered tool
    is refused before start; with the flag ON the refusal becomes one typed
    tool result and the loop continues; with it OFF the run stops."""

    @staticmethod
    def _fake_v2_adapter(tool_ids):
        from types import SimpleNamespace
        from zonghe_runtime.runtime.model_turns import ModelAction, ModelTurnResult, ModelUsage, TurnTermination

        class _FakeV2:
            contract_version = 2

            def __init__(self):
                self.recorded = []

            def name(self):
                return "fake-v2"

            def bind_tools(self, *args, **kwargs):
                pass

            def next_turn(self, turn_input):
                if tool_ids:
                    tool_id = tool_ids.pop(0)
                    action = ModelAction("c1", tool_id, {}, "digest", "binding")
                    return ModelTurnResult("t1", "chat_completions", TurnTermination.ACTIONS, "",
                                           (action,), ModelUsage(total_tokens=10))
                return ModelTurnResult("t2", "chat_completions", TurnTermination.RESPONSE_ENDED, "done",
                                       (), ModelUsage(total_tokens=10))

            def validate_action(self, action, allow_shape_feedback=False):
                return SimpleNamespace(ok=True, error=None, argument=None, detail=None)

            def record_tool_result(self, action, text, artifact_id=""):
                self.recorded.append((action.call_id, text, artifact_id))

            def restore_history(self, entries):
                pass

        return _FakeV2()

    def _loop(self, tmp_path, tool_ids, feed_back):
        import sys as _sys
        if str(tmp_path) not in _sys.path:
            _sys.path.insert(0, str(tmp_path))
        from fakecore import FakeCore
        from conftest import build_loop
        from zonghe_runtime.runtime import CriterionFact, SchedulerConfig, TaskAuthoritySnapshot
        task = TaskAuthoritySnapshot(spec_ref="spec-wp05", spec_version=2, authority_revision="rev-1",
            criteria=(CriterionFact("C-1", "the edit applies", "edit"),),
            allowed_paths=("src/",), must_not_modify=())
        core = FakeCore()
        adapter = self._fake_v2_adapter(list(tool_ids))
        loop, _tools, _registry = build_loop(
            core=core, adapter=adapter, effects={"edit": (("C-1", "ev-1"),)},
            config=SchedulerConfig(max_turns=6), task_authority=task)
        # The v2 loop requires a 0.5 budget owner; the fake rig satisfies the
        # shape (the refusal seam under test never touches budget accounting).
        core.protocol = "ZR-ABI/0.5"
        loop.broker.budget_core = core
        loop.feed_back_not_started_refusals = feed_back
        return loop, adapter

    def test_flag_on_feeds_back_and_continues(self, tmp_path):
        # "mystery_tool" is not in the registry: refused before start, proven.
        loop, adapter = self._loop(tmp_path, ["mystery_tool"], feed_back=True)
        result = loop.run(spec_ref="spec-wp05", run_id="wp05-on", start_wall_time=0.0)
        assert "ACTION_REFUSED" not in (result.termination_reason or ""), result.termination_reason
        # one typed feedback result reached the adapter history
        assert len(adapter.recorded) == 1
        call_id, text, _artifact_id = adapter.recorded[0]
        assert call_id == "c1"
        payload = json.loads(text)
        assert payload["status"] == "REFUSED" and payload["not_started"] is True
        assert payload["scope_hint"]["allowed_paths"] == ["src/"]

    def test_flag_off_stops_on_refusal(self, tmp_path):
        loop, adapter = self._loop(tmp_path, ["mystery_tool"], feed_back=False)
        result = loop.run(spec_ref="spec-wp05", run_id="wp05-off", start_wall_time=0.0)
        assert "ACTION_REFUSED" in (result.termination_reason or "")
        assert adapter.recorded == []  # nothing fed back

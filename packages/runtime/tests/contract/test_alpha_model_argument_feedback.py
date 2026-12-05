"""Known, complete tool argument mistakes may be corrected before any dispatch.

The real model adapter, durable loop and Core budget are exercised. The transport
alone supplies deterministic model replies; this suite is not real-model evidence.
"""
import json
import pytest

from test_upg2_native_model_v2 import make_session, reply, Transport, PROTOCOLS


@pytest.mark.parametrize("protocol", PROTOCOLS)
@pytest.mark.parametrize("arguments,error", [({}, "MISSING_REQUIRED"), ({"path": 7}, "WRONG_TYPE")])
def test_model_can_correct_known_shape_error_without_a_tool_charge(tmp_path, monkeypatch, protocol, arguments, error):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    transport = Transport([reply(protocol, calls=(("read_file", arguments),)),
        reply(protocol, calls=(("read_file", {"path": "one.txt"}),)), reply(protocol, text="read the actual note")])
    session = make_session(tmp_path, protocol, transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="argument-feedback")
        result = session.execute_loop()
        assert result.public_text == "read the actual note"
        assert len(transport.requests) == 3
        from zonghe_runtime.runtime.model_turns import ModelTurnResult
        from zonghe_runtime.runtime.providers import ProviderFailure
        first_batch = next(json.loads(e.entry.detail)["document"] for e in session._log.entries
                           if '"event": "MODEL_V2_BATCH"' in e.entry.detail)
        rejected_action = ModelTurnResult.restore(first_batch).actions[0]
        with pytest.raises(ProviderFailure, match="ACTION_SCHEMA_REFUSED"):
            session.model.validate_action(rejected_action)  # Other consumers remain strict.
        assert len(session.broker.adapters["read_file"].invocations) == 1
        occupied = session.core.budget_view()["occupied"]
        assert occupied["requests"] == 3 and occupied["tokens"] == 30 and occupied["tool_calls"] == 1
        body = json.loads(transport.requests[1].body)
        rendered = json.dumps(body)
        assert error in rendered and "not_started" in rendered and "path" in rendered
        if protocol == "chat_completions":
            assistant = next(m for m in body["messages"] if m["role"] == "assistant")
            assert json.loads(assistant["tool_calls"][0]["function"]["arguments"]) == arguments
        # A terminal replay must neither re-issue the rejected call nor pay for a new model request.
        assert session.execute_loop().public_text == result.public_text
        assert len(transport.requests) == 3
    finally:
        session.close()


def test_feedback_cursor_crash_is_recovered_without_duplicate_tool_results(tmp_path, monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    transport = Transport([reply("chat_completions", calls=(("read_file", {}),)),
        reply("chat_completions", calls=(("read_file", {"path": "one.txt"}),)), reply("chat_completions", text="actual note")])
    session = make_session(tmp_path, "chat_completions", transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="argument-feedback-crash")
        append = session._log.append
        marker = {"feedback": False, "crashed": False}
        def crash_after_feedback(**kwargs):
            try:
                event = json.loads(kwargs.get("detail", ""))
            except ValueError:
                event = {}
            if event.get("feedback_kind") == "ARGUMENT_SCHEMA":
                marker["feedback"] = True
            if marker["feedback"] and not marker["crashed"] and event.get("event") == "MODEL_V2_CURSOR":
                marker["crashed"] = True
                raise RuntimeError("simulated cursor-save interruption")
            return append(**kwargs)
        monkeypatch.setattr(session._log, "append", crash_after_feedback)
        with pytest.raises(RuntimeError, match="cursor-save interruption"):
            session.execute_loop()
        result = session.execute_loop()
        assert result.public_text == "actual note" and len(transport.requests) == 3
        messages = json.loads(transport.requests[1].body)["messages"]
        assert len([m for m in messages if m["role"] == "tool"]) == 1
        events = [json.loads(e.entry.detail) for e in session._log.entries if '"feedback_kind":' in e.entry.detail]
        assert len(events) == 1
        assert len(session.broker.adapters["read_file"].invocations) == 1
    finally:
        session.close()


@pytest.mark.parametrize("kind", ["malformed", "unknown_tool", "mixed_undeclared", "duplicate_id", "unknown_usage", "control", "extra_argument"])
def test_untrusted_or_uncertain_batches_still_fail_closed(tmp_path, monkeypatch, kind):
    from zonghe_runtime.runtime.providers import ProviderFailure
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    document = reply("chat_completions", calls=(("read_file", {"path": "one.txt"}),))
    calls = document["choices"][0]["message"]["tool_calls"]
    if kind == "malformed": calls[0]["function"]["arguments"] = '{"path":"one.txt","path":"two.txt"}'
    if kind == "unknown_tool": calls[0]["function"]["name"] = "invented_tool"
    if kind == "mixed_undeclared":
        calls.extend([{"id": "c1", "type": "function", "function": {"name": "read_file", "arguments": '{}'}},
                      {"id": "c2", "type": "function", "function": {"name": "invented_tool", "arguments": '{}'}}])
    if kind == "duplicate_id": calls.append(dict(calls[0]))
    if kind == "unknown_usage":
        document.pop("usage")
        calls[0]["function"]["arguments"] = '{}'
    if kind == "control":
        calls[0]["function"] = {"name": "request_input", "arguments": '{"question":7}'}
    if kind == "extra_argument": calls[0]["function"]["arguments"] = '{"path":"one.txt","authority":"allow"}'
    transport = Transport([document])
    session = make_session(tmp_path, "chat_completions", transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="argument-fail-closed")
        with pytest.raises(ProviderFailure): session.execute_loop()
        assert session.execute_loop().termination_reason == "MODEL_BUDGET_UNKNOWN_REQUIRES_REVIEW"
        assert len(transport.requests) == 1
        assert not session.broker.adapters["read_file"].invocations
    finally:
        session.close()


def test_fresh_session_resumes_after_feedback_without_reissuing_old_model_request(tmp_path, monkeypatch):
    from test_upg2_native_model_v2 import CORE, RUNTIME, bounds, ResourceBounds, RuntimeSession
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    initial_transport = Transport([reply("chat_completions", calls=(("read_file", {}),))])
    first = make_session(tmp_path, "chat_completions", initial_transport)
    try:
        first.open(spec_ref="T-NATIVE-SESSION", idempotency_key="feedback-reopen")
        append = first._log.append
        feedback = []
        def pause_after_cursor(**kwargs):
            linked = append(**kwargs)
            try: event = json.loads(kwargs.get("detail", ""))
            except ValueError: event = {}
            if event.get("feedback_kind") == "ARGUMENT_SCHEMA": feedback.append(event)
            if feedback and event.get("event") == "MODEL_V2_CURSOR" and event["state"]["status"] == "complete":
                first._execution_control = "pause"  # Simulate an owner boundary pause.
            return linked
        monkeypatch.setattr(first._log, "append", pause_after_cursor)
        assert first.execute_loop().termination_reason == "USER_PAUSE"
        assert len(initial_transport.requests) == 1
    finally:
        first.close()
    transport = Transport([reply("chat_completions", calls=(("read_file", {"path": "one.txt"}),)),
                           reply("chat_completions", text="resumed actual note")])
    model = NativeModelAdapter(first.model.spec, transport=transport, credential_resolver=lambda _: "")
    second = RuntimeSession(core_root=CORE, runtime_root=RUNTIME, workspace=first.workspace,
        meta_root=first.meta_root, run_home=first.run_home, native_host_config=tmp_path/"host.json",
        tool_call_bounds=bounds(), model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=8192,wall_seconds=30),
        model=model, permission_profile=tmp_path/"profile.json", use_workspace_catalogue=True)
    try:
        second.open(spec_ref="T-NATIVE-SESSION", idempotency_key="feedback-reopen")
        assert second.execute_loop().public_text == "resumed actual note"
        assert len(transport.requests) == 2
        assert len(second.broker.adapters["read_file"].invocations) == 1
        assert second.core.budget_view()["occupied"]["requests"] == 3
        events = [json.loads(e.entry.detail) for e in second._log.entries if '"feedback_kind":' in e.entry.detail]
        assert len(events) == 1
    finally:
        second.close()

"""Production OpenAI wire controls. Only a numeric IPv4 loopback peer is used."""
import json
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
import threading
import time

import pytest

from test_upg1_session_v05_composition import CORE, RUNTIME, bounds, native_files
from zonghe_runtime.desktop.native_config import NativeProviderConfig, NativeProviderService
from zonghe_runtime.runtime.model_turns import ModelTurnResult
from zonghe_runtime.runtime.provider_transport import CancellableTransport, HttpRequest
from zonghe_runtime.runtime.providers import ProviderFailure
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
from zonghe_runtime.runtime.session import RuntimeSession


USAGE = dict(input_tokens=7, output_tokens=3, total_tokens=10,
             input_tokens_details={"cached_tokens": 2}, output_tokens_details={"reasoning_tokens": 1})
CALL = dict(type="function_call", id="fc_read", call_id="call_read", name="read_file",
            arguments='{"path":"one.txt"}', status="completed")
REASONING = dict(type="reasoning", id="rs_read", summary=[], encrypted_content="opaque-fixture-reasoning")
SENTINEL = "synthetic-phase12-key"


def text_item(text):
    return dict(type="message", id="msg_text", role="assistant", status="completed",
                content=[dict(type="output_text", text=text, annotations=[])])


def response(output, *, status="completed", usage=USAGE, **extra):
    return dict(id="resp_fixture", object="response", status=status, output=output, usage=usage, **extra)


def sse(events):
    return b"".join(b"data: " + json.dumps(event).encode() + b"\n\n" for event in events)


def completed_events(output, *, delta_text=False):
    events = [{"type": "response.created", "response": {"id": "resp_fixture", "status": "in_progress"}}]
    for index, item in enumerate(output):
        item_id = item["id"]
        route = {"output_index": index, "item_id": item_id}
        seed = dict(item, status="in_progress")
        if item["type"] == "function_call":
            seed["arguments"] = ""
        elif item["type"] == "message":
            seed["content"] = []
        events.append(dict(type="response.output_item.added", output_index=index, item=seed))
        if item["type"] == "function_call":
            arguments = item["arguments"]
            for fragment in (arguments[:5], arguments[5:]):
                events.append(dict(type="response.function_call_arguments.delta", delta=fragment, **route))
            events.append(dict(type="response.function_call_arguments.done", arguments=arguments,
                               name=item["name"], **route))
        elif item["type"] == "message" and delta_text:
            text = item["content"][0]["text"]
            events.append(dict(type="response.output_text.delta", delta=text[:2], content_index=0, **route))
            events.append(dict(type="response.output_text.done", text=text, content_index=0, **route))
        events.append(dict(type="response.output_item.done", output_index=index, item=item))
    events.append(dict(type="response.completed", response=response(output)))
    return events


@pytest.fixture
def peer(monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    monkeypatch.setenv("PHASE12_FIXTURE_KEY", SENTINEL)
    replies, observed = [], []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            observed.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"]))),
                             self.headers.get("Authorization")))
            status, headers, body = replies.pop(0)
            if status is None:
                try:
                    body(self.wfile)
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    pass
                return
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value() if callable(value) else value)
            if not callable(body):
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                if callable(body):
                    body(self.wfile)
                else:
                    self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                pass

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/v1", replies, observed
        finally:
            server.shutdown()
            thread.join()


def adapter(url, *, protocol="openai_responses", streaming=False, timeout=30, effort=None):
    config = NativeProviderConfig(provider_id="openai-fixture", name="Fixture", model="fixture-v1",
        protocol=protocol, base_url=url, credential_mode="env", credential_env="PHASE12_FIXTURE_KEY",
        context_window_tokens=4096, streaming=streaming, max_output_tokens=128,
        request_timeout_seconds=timeout, reasoning_effort=effort)
    return NativeProviderService(config, test_profile=False, max_output_bytes=65536).adapter(config.provider_id)


def open_session(tmp_path, model, *, tokens=50, reopen=False):
    if reopen:
        workspace, host, permissions = (tmp_path / name for name in ("workspace", "host.json", "profile.json"))
    else:
        workspace, host, permissions = native_files(tmp_path)
        (workspace / "one.txt").write_text("fixture content", encoding="utf-8")
    return RuntimeSession(core_root=CORE, runtime_root=RUNTIME, workspace=workspace,
        meta_root=tmp_path / "meta", run_home=tmp_path / "state", native_host_config=host,
        tool_call_bounds=bounds(), model_request_bounds=ResourceBounds(
            requests=1, tool_calls=0, tokens=tokens, output_bytes=65536, wall_seconds=30),
        model=model, permission_profile=permissions, use_workspace_catalogue=True)


def enqueue(peer, document, *, status=200, headers=None):
    body = document if isinstance(document, bytes) else json.dumps(document).encode()
    peer[1].append((status, headers or {}, body))


@pytest.mark.parametrize("streaming", [False, True])
def test_production_responses_core_two_turn_tool_roundtrip(tmp_path, peer, streaming):
    first = [REASONING, dict(text_item("Reading"), phase="commentary"), CALL]
    second = [text_item("Finished")]
    for output in (first, second):
        enqueue(peer, sse(completed_events(output, delta_text=output is first)) if streaming else response(output))
    session = open_session(tmp_path, adapter(peer[0], streaming=streaming, effort="high"))
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="phase12-round-trip")
        result = session.execute_loop()
        assert result.public_text == "Finished"
        assert len(session.broker.adapters["read_file"].invocations) == 1
        assert [request[0] for request in peer[2]] == ["/v1/responses"] * 2
        _, outgoing, auth = peer[2][1]
        assert auth == f"Bearer {SENTINEL}"
        assert outgoing["store"] is False
        assert outgoing["include"] == ["reasoning.encrypted_content"]
        assert "previous_response_id" not in outgoing
        assert outgoing["reasoning"] == {"effort": "high"}
        assert any(item.get("id") == "msg_text" and item.get("status") == "completed"
                   and item.get("phase") == "commentary" for item in outgoing["input"])
        assert outgoing["tools"][0]["type"] == "function" and "function" not in outgoing["tools"][0]
        assert any(item.get("encrypted_content") == REASONING["encrypted_content"] for item in outgoing["input"])
        tool = [item for item in outgoing["input"] if item.get("type") == "function_call_output"]
        assert len(tool) == 1 and tool[0]["call_id"] == "call_read" and "fixture content" in tool[0]["output"]
        assert session.core.budget_view()["occupied"]["tokens"] == 20
        snapshot = session.last_run_snapshot
        assert (snapshot.cached_input_tokens, snapshot.reasoning_tokens, snapshot.usage_complete) == (4, 2, True)
    finally:
        session.close()


def test_strict_usage_does_not_invent_totals(peer):
    model = adapter(peer[0])
    for raw in ({"input_tokens": 7, "output_tokens": 3}, dict(USAGE, total_tokens=11),
                dict(USAGE, total_tokens=True), None):
        assert model._usage(raw).total_tokens is None
    assert model._usage(dict(input_tokens=0, output_tokens=0, total_tokens=0)).total_tokens == 0
    assert model._usage(USAGE).reasoning_tokens == 1
    assert model._usage(dict(USAGE, output_tokens_details={"reasoning_tokens": 4})).reasoning_tokens is None


@pytest.mark.parametrize("corruption", ["duplicate-terminal", "call-id", "item-id", "args", "missing-terminal",
                                          "post-terminal", "contradictory-terminal", "incomplete", "failure", "refusal"])
def test_responses_bad_stream_never_yields_partial_tools(peer, corruption):
    model = adapter(peer[0], streaming=True)
    events = completed_events([CALL])
    if corruption == "duplicate-terminal":
        events.append(events[-1])
    elif corruption == "call-id":
        events[-1] = dict(type="response.completed", response=response([dict(CALL, call_id="different")]))
    elif corruption == "item-id":
        events[2]["item_id"] = "different"
    elif corruption == "args":
        events[-2]["item"] = dict(CALL, arguments="{}")
    elif corruption == "missing-terminal":
        events.pop()
    elif corruption == "post-terminal":
        events.append(events[1])
    elif corruption == "contradictory-terminal":
        events[-1]["response"]["error"] = {"code": "server_error"}
    elif corruption == "incomplete":
        events = events[:3]
        events[2]["delta"] = "{"
        events.append(dict(type="response.incomplete", response=response([dict(CALL, arguments="{", status="incomplete")],
            status="incomplete", incomplete_details={"reason": "max_output_tokens"})))
    elif corruption == "failure":
        events[-1] = dict(type="response.failed", response=response([], status="failed", error={"code": "invalid_prompt"}))
    else:
        refusal = dict(text_item(""), content=[dict(type="refusal", refusal="Declined")])
        events = completed_events([CALL, refusal])
    enqueue(peer, sse(events))
    wire = model._transport.stream(HttpRequest(peer[0] + "/responses", {}, b"{}"), timeout_s=2)
    model._collector = None
    model._activity_begin()
    if corruption in {"duplicate-terminal", "call-id", "item-id", "args", "missing-terminal", "post-terminal", "contradictory-terminal"}:
        with pytest.raises(ProviderFailure):
            model._stream(wire)
    else:
        _, calls, complete, reason, usage = model._stream(wire)
        assert not calls and not complete and usage.total_tokens == 10
        if corruption == "incomplete":
            assert reason == "max_output_tokens"
        elif corruption == "refusal":
            assert reason == "refusal"


@pytest.mark.parametrize("sending", ["headers", "sse", "error"])
def test_monotonic_deadline_cuts_trickle(peer, sending):
    def trickle(output):
        if sending == "headers":
            output.write(b"HTTP/1.1 200 OK\r\nX-Drip:")
        for _ in range(25):
            output.write(b": keepalive\n\n" if sending == "sse" else b" ")
            output.flush()
            time.sleep(.045)

    peer[1].append(({"headers": None, "error": 429, "sse": 200}[sending], {}, trickle))
    transport = CancellableTransport(provider_id="fixture", use_proxy=False)
    request = HttpRequest(peer[0] + "/responses", {}, b"{}")
    started = time.monotonic()
    with pytest.raises(ProviderFailure, match="REQUEST_TIMEOUT"):
        if sending == "headers":
            transport.send(request, timeout_s=.22)
        else:
            list(transport.stream(request, timeout_s=.22).lines)
    assert time.monotonic() - started < .85


def test_private_continuation_cold_restore_fails_before_dispatch(peer):
    model = adapter(peer[0])
    saved = dict(turn_id="old-turn", protocol="openai_responses", termination="ACTIONS", public_text="",
                 actions=[], usage={}, reason="", private_continuation_required=True)
    restored = ModelTurnResult.restore(saved)
    model.restore_history([("assistant", restored)])
    with pytest.raises(ProviderFailure, match="PRIVATE_CONTINUATION_UNAVAILABLE"):
        model._messages("resume")
    assert not peer[2]


@pytest.mark.parametrize("streaming", [False, True])
def test_chat_compatibility_real_core_parity(tmp_path, peer, streaming):
    usage = dict(prompt_tokens=7, completion_tokens=3, total_tokens=10,
                 prompt_tokens_details={"cached_tokens": 2}, completion_tokens_details={"reasoning_tokens": 1})
    call = dict(id="chat_call", type="function", function={"name": "read_file", "arguments": CALL["arguments"]})
    for calls in ([call], []):
        reason = "tool_calls" if calls else "stop"
        message = dict(role="assistant", content="" if calls else "Chat finished")
        if calls:
            message["tool_calls"] = calls
        if streaming:
            if calls:
                message["tool_calls"] = [dict(call, index=0)]
            packets = [
                {"choices": [{"index": 0, "delta": message, "finish_reason": None}]},
                {"choices": [{"index": 0, "delta": {}, "finish_reason": reason}]},
                {"choices": [], "usage": usage},
            ]
            enqueue(peer, sse(packets) + b"data: [DONE]\n\n")
        else:
            enqueue(peer, dict(choices=[dict(message=message, finish_reason=reason)], usage=usage))
    model = adapter(peer[0], protocol="chat_completions", streaming=streaming, effort="low")
    session = open_session(tmp_path, model)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="chat-parity")
        assert session.execute_loop().public_text == "Chat finished"
        assert len(session.broker.adapters["read_file"].invocations) == 1
        assert [call[0] for call in peer[2]] == ["/v1/chat/completions"] * 2
        wire = peer[2][1][1]
        assert wire["reasoning_effort"] == "low" and wire["max_completion_tokens"] == 128
        assert any(message.get("tool_call_id") == "chat_call" for message in wire["messages"])
        assert session.core.budget_view()["occupied"]["tokens"] == 20
        assert session.last_run_snapshot.reasoning_tokens == 2
    finally:
        session.close()


@pytest.mark.parametrize(("status", "code", "failure"), [
    (401, "invalid_api_key", "AUTHENTICATION_FAILED"),
    (403, "permission_denied", "AUTHENTICATION_FAILED"),
    (429, "insufficient_quota", "QUOTA_EXHAUSTED"),
    (400, "context_length_exceeded", "PROVIDER_CONTEXT_LENGTH_EXCEEDED"),
    (400, "server_error", "MALFORMED_RESPONSE"),
    (404, "model_not_found", "MODEL_UNAVAILABLE"),
])
def test_permanent_failures_do_not_retry_or_project_response_body(tmp_path, peer, status, code, failure):
    enqueue(peer, {"error": {"code": code, "message": SENTINEL}}, status=status)
    session = open_session(tmp_path, adapter(peer[0], streaming=True))
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="permanent-error")
        with pytest.raises(ProviderFailure) as caught:
            session.execute_loop()
        assert caught.value.kind.value == failure and caught.value.status_code == status
        assert SENTINEL not in str(caught.value)
        assert len(peer[2]) == 1
        assert session.core.budget_view()["occupied"]["tokens"] == 50
    finally:
        session.close()


@pytest.mark.parametrize("retry_after", ["seconds", "date", "server"])
def test_transient_attempt_is_reserved_and_settled_independently(tmp_path, peer, retry_after):
    status = 503 if retry_after == "server" else 429
    def retry_date():
        # Compute the server date at response time, after Core/session startup.
        return format_datetime(datetime.now(timezone.utc) + timedelta(seconds=2), usegmt=True)

    delay = "" if status == 503 else "0.07" if retry_after == "seconds" else retry_date
    enqueue(peer, {"error": {"code": "rate_limit_exceeded"}}, status=status, headers={"rEtRy-AfTeR": delay})
    enqueue(peer, response([text_item("Retried")]))
    model = adapter(peer[0])
    session = open_session(tmp_path, model)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="transient-error")
        start = time.monotonic()
        assert session.execute_loop().public_text == "Retried"
        assert time.monotonic() - start >= (.05 if retry_after == "seconds" else .45)
        assert len(peer[2]) == 2 and peer[2][0] == peer[2][1]
        assert (model.facts.requests, model.facts.retries, model.facts.usage_complete) == (2, 1, False)
        occupied = session.core.budget_view()["occupied"]
        assert (occupied["requests"], occupied["tokens"]) == (2, 60)
    finally:
        session.close()


def test_retry_after_beyond_cap_stops_without_wait_or_repeat(tmp_path, peer):
    enqueue(peer, {"error": {"code": "rate_limit_exceeded"}}, status=429, headers={"Retry-After": "16"})
    model = adapter(peer[0])
    session = open_session(tmp_path, model)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="retry-delay-refusal")
        with pytest.raises(ProviderFailure, match="RATE_LIMITED"):
            session.execute_loop()
        assert len(peer[2]) == 1 and model.facts.retries == 0
    finally:
        session.close()


def test_timeout_after_substantive_delta_does_not_retry(tmp_path, peer):
    reply = completed_events([text_item("Partial")], delta_text=True)[:3]
    def slow(output):
        output.write(sse(reply))
        output.flush()
        time.sleep(1.8)

    peer[1].append((200, {}, slow))
    model = adapter(peer[0], streaming=True, timeout=1)
    session = open_session(tmp_path, model)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="substantive-timeout")
        with pytest.raises(ProviderFailure, match="REQUEST_TIMEOUT"):
            session.execute_loop()
        assert len(peer[2]) == 1 and model.facts.retries == 0
        assert session.core.budget_view()["occupied"]["tokens"] == 50
    finally:
        session.close()


def test_known_overrun_admits_no_tool_and_keeps_provider_measurement(tmp_path, peer):
    enqueue(peer, response([CALL], usage=dict(input_tokens=49, output_tokens=9, total_tokens=58)))
    session = open_session(tmp_path, adapter(peer[0]))
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="known-overrun")
        result = session.execute_loop()
        assert "BUDGET_OVERRUN" in result.termination_reason
        assert not session.broker.adapters["read_file"].invocations
        assert session.core.budget_view()["occupied"]["tokens"] == 58
        assert len(peer[2]) == 1
    finally:
        session.close()


def test_deadline_fences_late_dns_result_before_any_egress(peer, monkeypatch):
    release = threading.Event()
    real_lookup = socket.getaddrinfo

    def late_lookup(host, port, **kwargs):
        assert host == "127.0.0.1"
        assert release.wait(2)
        return real_lookup(host, port, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", late_lookup)
    transport = CancellableTransport(provider_id="dns", use_proxy=False)
    request = HttpRequest(peer[0] + "/responses", {}, b"{}")
    try:
        with pytest.raises(ProviderFailure, match="REQUEST_TIMEOUT"):
            transport.send(request, timeout_s=.15)
    finally:
        release.set()
    enqueue(peer, response([text_item("Second request")]))
    assert transport.send(request, timeout_s=2).status == 200
    assert len(peer[2]) == 1


def test_precontent_timeout_retries_and_settles_both_attempts(tmp_path, peer):
    def stalled(_):
        time.sleep(1.8)

    peer[1].append((None, {}, stalled))
    enqueue(peer, response([text_item("After deadline")]))
    model = adapter(peer[0], streaming=False, timeout=1)
    session = open_session(tmp_path, model)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="precontent-timeout")
        assert session.execute_loop().public_text == "After deadline"
        assert len(peer[2]) == 2 and model.facts.retries == 1
        assert session.core.budget_view()["occupied"]["tokens"] == 60
    finally:
        session.close()


def test_two_retries_is_a_hard_ceiling(tmp_path, peer):
    for _ in range(3):
        enqueue(peer, {}, status=503, headers={"Retry-After": "0"})
    session = open_session(tmp_path, adapter(peer[0]))
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="retry-count")
        with pytest.raises(ProviderFailure, match="SERVER_ERROR"):
            session.execute_loop()
        assert len(peer[2]) == 3
        assert session.model.facts.retries == 2
        assert session.core.budget_view()["occupied"]["tokens"] == 150
    finally:
        session.close()


def test_private_reasoning_pending_batch_stops_on_real_core_reopen(tmp_path, peer):
    second_call = dict(CALL, id="fc_second", call_id="call_second")
    enqueue(peer, response([REASONING, CALL, second_call]))
    session = open_session(tmp_path, adapter(peer[0]))
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="private-cold-resume")
        tool = session.broker.adapters["read_file"]
        original = tool.invoke

        def invoke_then_pause(call):
            result = original(call)
            session.inbox_service.submit(request_id="fixture-pause", kind="control", content="pause",
                                         payload={"verb": "pause"})
            return result

        tool.invoke = invoke_then_pause
        assert session.execute_loop().termination_reason == "USER_PAUSE"
        assert len(tool.invocations) == 1
    finally:
        session.close()

    cold = open_session(tmp_path, adapter(peer[0]), reopen=True)
    try:
        cold.open(spec_ref="T-NATIVE-SESSION", idempotency_key="private-cold-resume")
        cold.inbox_service.submit(request_id="fixture-resume", kind="control", content="resume",
                                  payload={"verb": "resume"})
        assert cold.execute_loop().termination_reason == "PRIVATE_CONTINUATION_UNAVAILABLE"
        assert len(peer[2]) == 1
        assert not cold.broker.adapters["read_file"].invocations
        assert cold.core.budget_view()["occupied"]["tool_calls"] == 1
    finally:
        cold.close()


def test_tools_wait_for_trusted_usage_and_keep_unknown_reservation(tmp_path, peer):
    enqueue(peer, response([CALL], usage=dict(USAGE, total_tokens=11)))
    session = open_session(tmp_path, adapter(peer[0]))
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="bad-usage-receipt")
        result = session.execute_loop()
        assert result.termination_reason == "MODEL_BUDGET_UNKNOWN_REQUIRES_REVIEW"
        assert not session.broker.adapters["read_file"].invocations
        assert session.core.budget_view()["occupied"]["tokens"] == 50
        assert session.last_run_snapshot.usage_complete is False
    finally:
        session.close()


def test_retry_consumes_fresh_window_slot_before_core_reservation(tmp_path, peer, monkeypatch):
    ledger = tmp_path / "live-window.json"
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_LEDGER", str(ledger))
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_ID", "phase12-loopback")
    monkeypatch.setenv("ZONGHE_WINDOW_GATE_CAP", "1")
    enqueue(peer, {}, status=503, headers={"Retry-After": "0"})
    session = open_session(tmp_path, adapter(peer[0]))
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="bounded-retry")
        with pytest.raises(ProviderFailure, match="WINDOW_REQUEST_CAP_EXCEEDED"):
            session.execute_loop()
        assert len(peer[2]) == 1
        assert session.core.budget_view()["occupied"]["requests"] == 1
        assert session.model.facts.requests == 1
    finally:
        session.close()

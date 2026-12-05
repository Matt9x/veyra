"""WP03 (OPT06): the three wire protocols share one termination classification.

The contract under test: a non-normal stop is classified against ONE
provider-neutral table -- known output limits become TRUNCATED_OUTPUT,
content refusals become REFUSED, everything unknown stays INCOMPLETE -- while
the ORIGINAL wire reason still travels on the result. Every classified turn
carries zero executable actions (whole-batch rejection is unchanged), and the
usage the wire reported is kept separate from the effect state.
"""
import json
from types import SimpleNamespace

import pytest

from zonghe_runtime.runtime.model_turns import TurnTermination, classify_incomplete_termination
from zonghe_runtime.runtime.native_model import NativeModelAdapter
from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
from zonghe_runtime.runtime.provider_transport import HttpResponse, StreamResponse
from zonghe_runtime.runtime.tools import ToolRegistry
from zonghe_runtime.runtime.tool_contracts import ToolManifest

PROTOCOLS = ("chat_completions", "anthropic_messages", "openai_responses")


def plain_body(protocol, reason):
    """A well-formed non-streaming body whose ONLY defect is the stop reason."""
    if protocol == "chat_completions":
        return {"choices": [{"message": {"role": "assistant", "content": "partial"}, "finish_reason": reason}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 2}}
    if protocol == "anthropic_messages":
        return {"id": "m", "type": "message", "content": [{"type": "text", "text": "partial"}],
                "stop_reason": reason, "usage": {"input_tokens": 5, "output_tokens": 2}}
    return {"id": "r", "status": reason, "output": [{"type": "message", "role": "assistant",
            "content": [{"type": "output_text", "text": "partial"}]}],
            "usage": {"input_tokens": 5, "output_tokens": 2}}


def refusal_body(protocol):
    if protocol == "chat_completions":
        return {"choices": [{"message": {"role": "assistant", "content": "", "refusal": "no"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 2}}
    return plain_body(protocol, "refusal")


class Transport:
    def __init__(self, body):
        self.body = body
        self.requests = []

    def send(self, request, *, timeout_s):
        self.requests.append(request)
        return HttpResponse(200, {}, json.dumps(self.body).encode())


def stream_lines(protocol, reason, *, terminal_frame=True):
    """One text delta, the classified stop reason, optionally NO terminal frame."""
    events = []
    if protocol == "chat_completions":
        events.append({"choices": [{"index": 0, "delta": {"content": "partial"}}]})
        events.append({"choices": [{"index": 0, "delta": {}, "finish_reason": reason}],
                       "usage": {"prompt_tokens": 5, "completion_tokens": 2}})
    elif protocol == "anthropic_messages":
        events.append({"type": "message_start", "message": {"usage": {"input_tokens": 5}}})
        events.append({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}})
        events.append({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "partial"}})
        events.append({"type": "content_block_stop", "index": 0})
        events.append({"type": "message_delta", "delta": {"stop_reason": reason}, "usage": {"output_tokens": 2}})
        if terminal_frame:
            events.append({"type": "message_stop"})
    else:
        events.append({"type": "response.output_text.delta", "delta": "partial"})
        if terminal_frame:
            events.append({"type": "response.completed" if reason == "completed" else "response." + reason,
                           "response": {"status": reason, "usage": {"input_tokens": 5, "output_tokens": 2}}})
    lines = []
    for event in events:
        for line in ("data: " + json.dumps(event) + "\n\n").encode().splitlines(keepends=True):
            lines.append(line)
    if protocol == "chat_completions" and terminal_frame:
        lines.append(b"data: [DONE]\n\n")
    return lines


class StreamingTransport:
    def __init__(self, lines):
        self.lines = lines
        self.requests = []

    def stream(self, request, *, timeout_s):
        self.requests.append(request)
        return StreamResponse(200, {}, iter(self.lines))


def make_model(protocol, transport, *, streaming=False):
    model = NativeModelAdapter(ProviderSpec(provider_id="synthetic", model="fixture",
        base_url="https://example.invalid/v1", api_key_env="UNUSED", streaming=streaming,
        rate_limit=RateLimitProfile(max_retries=0)), protocol=protocol, transport=transport,
        credential_resolver=lambda _: "")
    model.bind_tools(lambda: ToolRegistry(), lambda: ToolManifest())
    return model


def next_turn(model):
    return model.next_turn(SimpleNamespace(context=SimpleNamespace(text="fixture")))


# -- the classification table itself -----------------------------------------


@pytest.mark.parametrize("protocol,reason,expected", [
    ("chat_completions", "length", TurnTermination.TRUNCATED_OUTPUT),
    ("chat_completions", "content_filter", TurnTermination.TRUNCATED_OUTPUT),
    ("chat_completions", "refusal", TurnTermination.REFUSED),
    ("chat_completions", "weird_new_reason", TurnTermination.INCOMPLETE),
    ("chat_completions", "MISSING_TERMINAL", TurnTermination.INCOMPLETE),
    ("anthropic_messages", "max_tokens", TurnTermination.TRUNCATED_OUTPUT),
    ("anthropic_messages", "refusal", TurnTermination.REFUSED),
    ("openai_responses", "incomplete", TurnTermination.TRUNCATED_OUTPUT),
    ("openai_responses", "failed", TurnTermination.REFUSED),
])
def test_table_maps_wire_reasons_to_neutral_classes(protocol, reason, expected):
    assert classify_incomplete_termination(protocol, reason) is expected


def test_message_refusal_field_overrides_finish_reason():
    assert classify_incomplete_termination("chat_completions", "stop", message_refusal=True) is TurnTermination.REFUSED


def test_unknown_reason_is_never_promoted_to_a_known_class():
    assert classify_incomplete_termination("chat_completions", None) is TurnTermination.INCOMPLETE


# -- the real adapter path (non-streaming) -----------------------------------


@pytest.mark.parametrize("protocol,reason,expected", [
    ("chat_completions", "length", TurnTermination.TRUNCATED_OUTPUT),
    ("chat_completions", "content_filter", TurnTermination.TRUNCATED_OUTPUT),
    ("chat_completions", "refusal", TurnTermination.REFUSED),
    ("anthropic_messages", "max_tokens", TurnTermination.TRUNCATED_OUTPUT),
    ("anthropic_messages", "refusal", TurnTermination.REFUSED),
    ("openai_responses", "incomplete", TurnTermination.TRUNCATED_OUTPUT),
    ("openai_responses", "failed", TurnTermination.REFUSED),
])
def test_plain_turn_carries_neutral_class_original_reason_and_usage(protocol, reason, expected):
    body = refusal_body(protocol) if reason == "refusal" and protocol == "chat_completions" else plain_body(protocol, reason)
    result = next_turn(make_model(protocol, Transport(body)))
    assert result.termination is expected
    assert result.actions == ()
    assert result.reason == ("refusal" if reason == "refusal" and protocol == "chat_completions" else reason)
    assert result.usage.total_tokens == 7  # usage survives; effect state is separate


# -- the real adapter path (streaming) ---------------------------------------


@pytest.mark.parametrize("protocol,reason,expected", [
    ("chat_completions", "length", TurnTermination.TRUNCATED_OUTPUT),
    ("chat_completions", "content_filter", TurnTermination.TRUNCATED_OUTPUT),
    ("anthropic_messages", "max_tokens", TurnTermination.TRUNCATED_OUTPUT),
    ("openai_responses", "incomplete", TurnTermination.TRUNCATED_OUTPUT),
])
def test_streamed_known_limit_is_classified_not_masked(protocol, reason, expected):
    result = next_turn(make_model(protocol, StreamingTransport(stream_lines(protocol, reason)), streaming=True))
    assert result.termination is expected
    assert result.actions == ()
    assert result.reason == reason


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_streamed_missing_terminal_frame_stays_incomplete(protocol):
    result = next_turn(make_model(protocol, StreamingTransport(stream_lines(protocol, None, terminal_frame=False)), streaming=True))
    assert result.termination is TurnTermination.INCOMPLETE
    assert result.actions == ()

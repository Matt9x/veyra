"""PW-3.2: the STREAMING wire branch (STREAMING, default OFF).

Contract locked here:

1. Flag ships OFF; a streaming-enabled provider is opt-in via the flag AND
   an explicit constructor argument (the runner resolves the flag).
2. The SSE branch aggregates ordered Chat-Completions chunks into the SAME
   payload shape the non-streaming path returns: choices[0].message.content
   (text deltas joined), tool_calls (fragment arguments concatenated per
   index), finish_reason and usage taken from the terminal chunk. The decode
   downstream (assemble_turn / _decode_payload) cannot tell the difference.
3. No executable surface before the turn closes: the branch returns ONE
   payload after the stream ends -- it never yields per-chunk decisions.
4. [DONE] terminates the stream; a stream that ends without it is a
   transport error (a cut stream must not silently look complete).
5. Missing content in a chunk is not an error (heartbeat/role chunks);
   malformed JSON in a data: line is refused (invalid_json discipline).
"""
from __future__ import annotations

import json
import unittest

from veritas.campaign_flags import flag_by_name, resolve_flag
from veritas.provider import OpenAICompatibleProvider, ProviderError


def _sse(*events: dict | str) -> bytes:
    lines = []
    for event in events:
        if event == "DONE":
            lines.append("data: [DONE]\n\n")
        else:
            lines.append("data: " + json.dumps(event) + "\n\n")
    return "".join(lines).encode("utf-8")


def _chunk(delta: dict, *, finish: str | None = None, usage: dict | None = None) -> dict:
    chunk = {"id": "s1", "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
    if usage is not None:
        chunk["usage"] = usage
    return chunk


class _FakeStreamResponse:
    def __init__(self, body: bytes, headers: dict | None = None):
        self._body = body
        self.headers = headers or {}
        self.status = 200

    def read1(self, n: int) -> bytes:
        data, self._body = self._body[:n], self._body[n:]
        return data

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class StreamingFlagTests(unittest.TestCase):
    def test_streaming_ships_off(self):
        spec = flag_by_name("STREAMING")
        self.assertFalse(spec.default)
        self.assertFalse(resolve_flag(spec, environ={}))
        self.assertTrue(resolve_flag(spec, environ={"VERITAS_FLAG_STREAMING": "1"}))


class SseAggregationTests(unittest.TestCase):
    def _provider(self, body: bytes) -> OpenAICompatibleProvider:
        provider = OpenAICompatibleProvider.__new__(OpenAICompatibleProvider)
        OpenAICompatibleProvider.__init__(
            provider, base_url="http://pw32.invalid/v1", model="fixture"
        )
        provider._stream_transport = lambda request, timeout: _FakeStreamResponse(body)
        return provider

    def test_text_deltas_join_into_the_frozen_payload_shape(self):
        body = _sse(
            _chunk({"role": "assistant", "content": "read "}),
            _chunk({"content": "the file"}),
            _chunk({"content": " now"}),
            _chunk({}, finish="stop", usage={"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}),
            "DONE",
        )
        provider = self._provider(body)
        payload = provider._streaming_payload(
            stream_transport=provider._stream_transport, request=None
        )
        message = payload["choices"][0]["message"]
        self.assertEqual(message["content"], "read the file now")
        self.assertEqual(payload["choices"][0]["finish_reason"], "stop")
        self.assertEqual(payload["usage"]["total_tokens"], 5)

    def test_tool_call_fragments_concatenate_per_index(self):
        body = _sse(
            _chunk({"tool_calls": [{"index": 0, "id": "c1", "type": "function",
                                    "function": {"name": "read_file", "arguments": '{"path"'}}]}),
            _chunk({"tool_calls": [{"index": 0,
                                    "function": {"arguments": ': "notes.md"}'}}]}),
            _chunk({}, finish="tool_calls"),
            "DONE",
        )
        provider = self._provider(body)
        payload = provider._streaming_payload(
            stream_transport=provider._stream_transport, request=None
        )
        call = payload["choices"][0]["message"]["tool_calls"][0]
        self.assertEqual(call["function"]["name"], "read_file")
        self.assertEqual(call["function"]["arguments"], '{"path": "notes.md"}')

    def test_missing_done_is_a_transport_error(self):
        body = _sse(_chunk({"content": "partial"}))  # no [DONE]
        provider = self._provider(body)
        with self.assertRaises(ProviderError) as caught:
            provider._streaming_payload(
                stream_transport=provider._stream_transport, request=None
            )
        self.assertEqual(caught.exception.error_class, "transport_error")

    def test_malformed_data_line_is_invalid_json(self):
        provider = self._provider(b"data: {not json}\n\n")
        with self.assertRaises(ProviderError) as caught:
            provider._streaming_payload(
                stream_transport=provider._stream_transport, request=None
            )
        self.assertEqual(caught.exception.error_class, "invalid_json")

    def test_decide_response_payload_uses_the_stream_when_enabled(self):
        body = _sse(
            _chunk({"role": "assistant", "content": json.dumps(
                {"kind": "tool_call", "name": "read_file", "args": {"path": "notes.md"}})}),
            _chunk({}, finish="stop"),
            "DONE",
        )
        provider = self._provider(body)
        provider.stream_enabled = True
        payload = provider.decide_response_payload("context", stream_transport=provider._stream_transport)
        decision = OpenAICompatibleProvider._decode_payload(payload)
        self.assertEqual(decision.kind, "tool_call")
        self.assertEqual(decision.name, "read_file")

    def test_default_payload_path_never_touches_the_stream(self):
        provider = self._provider(_sse(_chunk({"content": "streamed"}), "DONE"))
        # stream_enabled False (the default): decide_response_payload raises
        # on the missing network rather than silently reading the stream.
        provider.stream_enabled = False
        with self.assertRaises(ProviderError):
            provider.decide_response_payload("context")


if __name__ == "__main__":
    unittest.main()

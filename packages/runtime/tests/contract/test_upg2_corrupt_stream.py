"""Corrupt streamed frames must not produce executable proposals."""
import json
from types import SimpleNamespace
import pytest


@pytest.mark.parametrize("bad_frame", [b"data: {broken}\n", b"data: \xff\n", b"data: []\n"])
def test_complete_terminal_does_not_rehabilitate_a_corrupt_stream(bad_frame):
    from zonghe_runtime.runtime.openai_compatible import OpenAICompatibleAdapter
    from zonghe_runtime.runtime.providers import ProviderFailure, ProviderSpec
    from zonghe_runtime.runtime.provider_transport import StreamResponse
    call = {"choices": [{"delta": {"tool_calls": [{"index": 0, "id": "c1", "function": {"name": "submit_tool_call", "arguments": json.dumps({"tool": "read_file", "arguments": {"path": "README.md"}})}}]}, "finish_reason": None}]}
    terminal = {"choices": [{"delta": {}, "finish_reason": "tool_calls"}]}
    class Wire:
        def stream(self, request, timeout_s):
            return StreamResponse(200, {}, iter([b"data: " + json.dumps(call).encode() + b"\n", bad_frame, b"data: " + json.dumps(terminal).encode() + b"\n", b"data: [DONE]\n"]))
    spec = ProviderSpec(provider_id="offline", model="test", base_url="https://example.invalid", api_key_env="UNUSED", streaming=True)
    adapter = OpenAICompatibleAdapter(spec, native_tools=True, transport=Wire(), credential_resolver=lambda _: "synthetic")
    with pytest.raises(ProviderFailure):
        adapter.propose(SimpleNamespace(text="read file"))

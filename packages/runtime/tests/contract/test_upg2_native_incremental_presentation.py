import json
from types import SimpleNamespace

import pytest

from zonghe_runtime.runtime.native_model import NativeModelAdapter
from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
from zonghe_runtime.runtime.provider_transport import StreamResponse
from zonghe_runtime.runtime.tools import ToolRegistry
from zonghe_runtime.runtime.tool_contracts import ToolManifest


@pytest.mark.parametrize("split", [1, 9, 24])
def test_credential_echo_across_deltas_is_redacted_while_safe_text_streams(split):
    secret = "synthetic-sensitive-token"
    seen = []
    def event(value):
        return ("data: " + json.dumps(value) + "\n\n").encode()
    class Transport:
        def stream(self, request, *, timeout_s):
            def lines():
                for text in ("safe text " * 30, secret[:split], secret[split:], " final text " * 30):
                    for line in event(dict(choices=[dict(index=0, delta=dict(content=text), finish_reason=None)])).splitlines(keepends=True):
                        yield line
                assert any(kind == "text" and text for kind, text in seen), "no text was published before the terminal"
                for line in event(dict(choices=[dict(index=0, delta={}, finish_reason="stop")], usage=dict(prompt_tokens=1, completion_tokens=1))).splitlines(keepends=True):
                    yield line
                yield b"data: [DONE]\n"
                yield b"\n"
            return StreamResponse(200, {}, lines())
    model = NativeModelAdapter(ProviderSpec(provider_id="synthetic", model="fixture", base_url="https://example.invalid/v1",
        api_key_env="UNUSED", streaming=True, rate_limit=RateLimitProfile(max_retries=0)), transport=Transport(),
        credential_resolver=lambda _: secret, on_presentation=lambda kind, text: seen.append((kind, text)))
    model.bind_tools(lambda: ToolRegistry(), lambda: ToolManifest())
    result = model.next_turn(SimpleNamespace(context=SimpleNamespace(text="Read-only fixture")))
    presented = "".join(text for kind, text in seen if kind == "text")
    assert secret not in presented and secret not in result.public_text
    assert presented == result.public_text
    assert result.public_text.startswith("safe text ")


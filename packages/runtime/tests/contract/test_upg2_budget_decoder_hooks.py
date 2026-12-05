"""The production decoder settles the matching request, including SSE aliases."""
import json
from types import SimpleNamespace
import pytest


@pytest.mark.parametrize("streamed", [False, True])
def test_decoder_supplies_current_normalized_usage_and_response_identity(streamed):
    from zonghe_runtime.runtime.openai_compatible import OpenAICompatibleAdapter
    from zonghe_runtime.runtime.provider_transport import HttpResponse, StreamResponse
    from zonghe_runtime.runtime.providers import ProviderSpec
    calls = []
    message = {"content": json.dumps({"kind": "PROPOSE_FINISH", "rationale": "reply"})}
    usage = {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7}
    class MeasuredWire:
        def send(self, request, timeout_s):
            self.response = HttpResponse(200, {}, json.dumps({"choices": [{"message": message, "finish_reason": "stop"}], "usage": usage}).encode())
            return self.response
        def stream(self, request, timeout_s):
            self.response = StreamResponse(200, {}, iter([b"data: " + json.dumps({"choices": [{"delta": message, "finish_reason": "stop"}], "usage": usage}).encode() + b"\n", b"data: [DONE]\n"]))
            return self.response
        def alias_response(self, original, alias):
            assert original is self.response
            self.response = alias
            calls.append("alias")
        def finish_request(self, response, *, usage):
            assert response is self.response
            calls.append((usage.tokens, usage.source))
    spec = ProviderSpec(provider_id="offline", model="test", base_url="https://example.invalid", api_key_env="UNUSED", streaming=streamed)
    adapter = OpenAICompatibleAdapter(spec, transport=MeasuredWire(), credential_resolver=lambda _: "synthetic")
    adapter.propose(SimpleNamespace(text="explain"))
    assert calls[-1] == (7, "provider_reported_chat_completions")
    assert ("alias" in calls) is streamed


def test_final_transport_failure_reports_unknown_before_return():
    from zonghe_runtime.runtime.openai_compatible import OpenAICompatibleAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec, ProviderFailure, ProviderFailureKind, RateLimitProfile
    failed = []
    class BrokenWire:
        def send(self, request, timeout_s):
            raise ProviderFailure("interrupted", kind=ProviderFailureKind.STREAM_INTERRUPTED, provider_id="offline")
        def fail_current_request(self):
            failed.append(True)
    spec = ProviderSpec(provider_id="offline", model="test", base_url="https://example.invalid", api_key_env="UNUSED", rate_limit=RateLimitProfile(max_retries=0))
    adapter = OpenAICompatibleAdapter(spec, transport=BrokenWire(), credential_resolver=lambda _: "synthetic")
    with pytest.raises(ProviderFailure):
        adapter.propose(SimpleNamespace(text="explain"))
    assert failed == [True]

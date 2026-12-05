"""WP04 (OPT07): the complete wire is admitted against the declared window.

Under test:

1. DECLARED WINDOW -- a request whose estimated tokens (bytes/4, uncalibrated,
   identity recorded) plus the output reserve exceed the declared window is
   refused BEFORE HTTP; Chinese text, JSON bodies and long tool schemas all
   count through the same byte measure.

2. FAIL CLOSED, NEVER TRIM -- the refusal is a typed ProviderFailure; nothing
   is removed from the request to make it fit.

3. UNKNOWN IS EXPLICIT -- no declared window yields an admitted verdict whose
   source is "unknown": never a fake zero, never a fake measured pass.

4. ESTIMATED VS MEASURED -- the verdict carries the estimator identity and the
   estimate; the provider's measured usage rides separately in the turn usage.
"""
import json
from types import SimpleNamespace

import pytest

from zonghe_runtime.runtime.model_window import (
    ESTIMATOR_ID,
    SOURCE_DECLARED,
    SOURCE_UNKNOWN,
    ModelWindow,
    check_wire_window,
    estimate_wire_tokens,
)
from zonghe_runtime.runtime.native_model import NativeModelAdapter
from zonghe_runtime.runtime.providers import ProviderFailure, ProviderSpec, RateLimitProfile
from zonghe_runtime.runtime.provider_transport import HttpResponse
from zonghe_runtime.runtime.tools import ToolRegistry
from zonghe_runtime.runtime.tool_contracts import ToolManifest


class TestEstimator:
    def test_identity_is_stable(self):
        assert ESTIMATOR_ID == "bytes_per_4_v1_uncalibrated"

    def test_ceiling_division_never_reports_zero_for_non_empty(self):
        assert estimate_wire_tokens(1) == 1
        assert estimate_wire_tokens(4) == 1
        assert estimate_wire_tokens(5) == 2
        assert estimate_wire_tokens(0) == 0

    def test_multibyte_content_counts_bytes_not_chars(self):
        # 300 CJK chars = 900 UTF-8 bytes = 225 tokens by bytes/4 (not 75 by chars/4).
        assert estimate_wire_tokens(len(("汉" * 300).encode("utf-8"))) == 225


class TestVerdict:
    def test_within_window_admitted(self):
        window = ModelWindow(context_window_tokens=1000, output_reserve_tokens=100)
        verdict = check_wire_window(4 * 800, window)
        assert verdict.admitted and verdict.total_estimated_tokens == 900
        assert verdict.known and verdict.source == SOURCE_DECLARED
        assert verdict.as_dict()["estimator_id"] == ESTIMATOR_ID

    def test_over_window_refused_with_breakdown(self):
        window = ModelWindow(context_window_tokens=1000, output_reserve_tokens=100)
        verdict = check_wire_window(4 * 901, window)
        assert not verdict.admitted
        assert verdict.estimated_input_tokens == 901
        assert verdict.output_reserve_tokens == 100

    def test_exact_boundary_admitted(self):
        window = ModelWindow(context_window_tokens=1000, output_reserve_tokens=100)
        assert check_wire_window(4 * 900, window).admitted

    def test_unknown_window_is_explicit_and_admitted(self):
        window = ModelWindow.unknown(output_reserve_tokens=512)
        verdict = check_wire_window(10_000_000, window)
        assert verdict.admitted  # nothing known to be wrong
        assert not verdict.known
        assert verdict.source == SOURCE_UNKNOWN
        assert verdict.context_window_tokens is None
        assert verdict.total_estimated_tokens > 0  # never a fake zero

    def test_reserve_is_charged_on_top(self):
        window = ModelWindow(context_window_tokens=700, output_reserve_tokens=600)
        # Input alone would fit (200 tokens), input+reserve does not.
        assert not check_wire_window(4 * 200, window).admitted


def make_model(window, capture, protocol="chat_completions"):
    class Transport:
        def send(self, request, *, timeout_s):
            capture["body"] = request.body
            capture["sent"] = capture.get("sent", 0) + 1
            if protocol == "chat_completions":
                body = {"choices": [{"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 11, "completion_tokens": 2}}
            elif protocol == "anthropic_messages":
                body = {"id": "message", "type": "message", "content": [{"type": "text", "text": "ok"}],
                        "stop_reason": "end_turn", "usage": {"input_tokens": 11, "output_tokens": 2}}
            else:
                body = {"id": "response", "status": "completed", "output": [{"type": "message", "role": "assistant",
                    "content": [{"type": "output_text", "text": "ok"}]}], "usage": {"input_tokens": 11, "output_tokens": 2}}
            return HttpResponse(200, {}, json.dumps(body).encode())

    model = NativeModelAdapter(ProviderSpec(provider_id="synthetic", model="fixture",
        base_url="https://example.invalid/v1", api_key_env="UNUSED", streaming=False,
        rate_limit=RateLimitProfile(max_retries=0)), transport=Transport(),
        credential_resolver=lambda _: "", window=window, protocol=protocol)
    model.bind_tools(lambda: ToolRegistry(), lambda: ToolManifest())
    return model


class TestAdapterAdmission:
    def test_oversized_wire_refused_before_http(self):
        capture = {}
        window = ModelWindow(context_window_tokens=2048, output_reserve_tokens=128)
        model = make_model(window, capture)
        huge_context = "x" * (4 * 4096)  # ~4096 tokens of context alone
        with pytest.raises(ProviderFailure) as excinfo:
            model.next_turn(SimpleNamespace(context=SimpleNamespace(text=huge_context)))
        assert "MODEL_WINDOW_EXCEEDED" in str(excinfo.value)
        assert capture.get("sent", 0) == 0  # nothing reached HTTP
        assert model.window_verdicts and not model.window_verdicts[-1].admitted

    def test_unknown_window_sends_and_records_explicit_verdict(self):
        capture = {}
        model = make_model(ModelWindow.unknown(output_reserve_tokens=64), capture)
        result = model.next_turn(SimpleNamespace(context=SimpleNamespace(text="small fixture")))
        assert result.termination.value == "RESPONSE_ENDED"
        assert capture["sent"] == 1
        assert model.window_verdicts[-1].source == SOURCE_UNKNOWN
        # measured usage rides separately from the estimate
        assert result.usage.total_tokens == 13

    def test_chinese_and_schema_content_count_through_bytes(self):
        capture = {}
        window = ModelWindow(context_window_tokens=512, output_reserve_tokens=64)
        model = make_model(window, capture)
        cjk = ("汉" * 1500)  # 4500 bytes -> 1125 tokens > 512-64
        with pytest.raises(ProviderFailure) as excinfo:
            model.next_turn(SimpleNamespace(context=SimpleNamespace(text=cjk)))
        assert "MODEL_WINDOW_EXCEEDED" in str(excinfo.value)
        assert capture.get("sent", 0) == 0

    def test_declared_window_admits_normal_request(self):
        capture = {}
        window = ModelWindow(context_window_tokens=65536, output_reserve_tokens=512)
        model = make_model(window, capture)
        result = model.next_turn(SimpleNamespace(context=SimpleNamespace(text="normal sized request")))
        assert result.termination.value == "RESPONSE_ENDED"
        assert model.window_verdicts[-1].admitted
        assert model.window_verdicts[-1].source == SOURCE_DECLARED


@pytest.mark.parametrize("protocol", ["anthropic_messages", "openai_responses"])
@pytest.mark.parametrize("case", ["declared-small", "declared-large", "unknown"])
def test_other_protocols_bind_the_complete_wire_to_the_window(protocol, case):
    capture = {}
    window = (ModelWindow.unknown(output_reserve_tokens=64) if case == "unknown" else
              ModelWindow(context_window_tokens=256 if case == "declared-small" else 65536,
                          output_reserve_tokens=64))
    model = make_model(window, capture, protocol=protocol)
    context = SimpleNamespace(context=SimpleNamespace(text="汉" * 1000))
    if case == "declared-small":
        with pytest.raises(ProviderFailure, match="MODEL_WINDOW_EXCEEDED"):
            model.next_turn(context)
        assert capture.get("sent", 0) == 0 and not model.window_verdicts[-1].admitted
    else:
        result = model.next_turn(context)
        assert result.public_text == "ok" and result.usage.total_tokens == 13
        assert capture["sent"] == 1 and model.window_verdicts[-1].admitted
        wire = json.loads(capture["body"])
        assert any("汉" * 1000 in str(message) for message in wire.get("messages", wire.get("input", [])))
        verdict = model.window_verdicts[-1]
        assert verdict.estimated_input_tokens > 0
        assert verdict.source == (SOURCE_UNKNOWN if case == "unknown" else SOURCE_DECLARED)
        assert verdict.context_window_tokens == (None if case == "unknown" else 65536)

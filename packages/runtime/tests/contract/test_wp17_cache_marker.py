"""WP17 (OPT19): the offline cache-marker contract.

Under test:

1. DISABLED IS BYTE-IDENTICAL -- no config, or enabled=False, returns the
   exact same body (no marker, no new keys).

2. CAPABILITY-GATED -- an undeclared capability applies nothing even when
   enabled; only the declared anthropic marker is wired.

3. PROTOCOL-SCOPED -- chat_completions and openai_responses bodies are never
   touched (no strange fields on endpoints with no standard marker).

4. ANTHROPIC MARKER SHAPE -- exactly one cache_control on the LAST system
   block; string and block-list system forms both handled; the rest of the
   body is unchanged.

5. BASELINE IDENTITY -- the baseline key moves when the model or the tool
   schema fingerprint moves, and is stable otherwise.
"""

from copy import deepcopy

from zonghe_runtime.runtime.cache_marker import (
    CacheMarkerConfig,
    apply_cache_markers,
    baseline_key,
)


def anthropic_body():
    return {
        "model": "fixture",
        "system": "You are the harness.",
        "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}],
        "max_tokens": 64,
    }


class TestDisabled:
    def test_no_config_is_byte_identical(self):
        body = anthropic_body()
        assert apply_cache_markers(deepcopy(body), "anthropic_messages", None) == body

    def test_disabled_config_is_byte_identical(self):
        body = anthropic_body()
        config = CacheMarkerConfig(enabled=False, capability="anthropic_cache_control")
        assert apply_cache_markers(deepcopy(body), "anthropic_messages", config) == body


class TestCapabilityGate:
    def test_undeclared_capability_applies_nothing(self):
        body = anthropic_body()
        config = CacheMarkerConfig(enabled=True, capability="", model_id="m", tool_schema_fingerprint="t")
        assert apply_cache_markers(deepcopy(body), "anthropic_messages", config) == body

    def test_unknown_capability_applies_nothing(self):
        body = anthropic_body()
        config = CacheMarkerConfig(enabled=True, capability="vendor_secret_marker")
        assert apply_cache_markers(deepcopy(body), "anthropic_messages", config) == body


class TestProtocolScope:
    def test_chat_completions_never_touched(self):
        body = {"model": "m", "messages": [{"role": "system", "content": "sys"}]}
        config = CacheMarkerConfig(enabled=True, capability="anthropic_cache_control")
        assert apply_cache_markers(deepcopy(body), "chat_completions", config) == body

    def test_responses_never_touched(self):
        body = {"model": "m", "instructions": "sys", "input": []}
        config = CacheMarkerConfig(enabled=True, capability="anthropic_cache_control")
        assert apply_cache_markers(deepcopy(body), "openai_responses", config) == body


class TestAnthropicMarker:
    def test_string_system_gains_exactly_one_marker(self):
        config = CacheMarkerConfig(enabled=True, capability="anthropic_cache_control")
        marked = apply_cache_markers(anthropic_body(), "anthropic_messages", config)
        assert isinstance(marked["system"], list)
        assert len(marked["system"]) == 1
        assert marked["system"][0]["cache_control"] == {"type": "ephemeral"}
        assert marked["system"][0]["text"] == "You are the harness."
        # everything else unchanged
        shallow = dict(marked)
        shallow.pop("system")
        expected = dict(anthropic_body())
        expected.pop("system")
        assert shallow == expected

    def test_block_system_marks_only_the_last_block(self):
        body = anthropic_body()
        body["system"] = [
            {"type": "text", "text": "first"},
            {"type": "text", "text": "second"},
        ]
        config = CacheMarkerConfig(enabled=True, capability="anthropic_cache_control")
        marked = apply_cache_markers(body, "anthropic_messages", config)
        assert marked["system"][0] == {"type": "text", "text": "first"}
        assert marked["system"][-1]["cache_control"] == {"type": "ephemeral"}

    def test_empty_system_unchanged(self):
        body = anthropic_body()
        body["system"] = ""
        config = CacheMarkerConfig(enabled=True, capability="anthropic_cache_control")
        assert apply_cache_markers(body, "anthropic_messages", config) == body


class TestBaseline:
    def test_baseline_stable_for_same_inputs(self):
        first = baseline_key(CacheMarkerConfig(enabled=True, capability="anthropic_cache_control", model_id="m1", tool_schema_fingerprint="t1"))
        second = baseline_key(CacheMarkerConfig(enabled=True, capability="anthropic_cache_control", model_id="m1", tool_schema_fingerprint="t1"))
        assert first == second

    def test_model_change_resets_baseline(self):
        first = baseline_key(CacheMarkerConfig(enabled=True, capability="anthropic_cache_control", model_id="m1", tool_schema_fingerprint="t1"))
        moved = baseline_key(CacheMarkerConfig(enabled=True, capability="anthropic_cache_control", model_id="m2", tool_schema_fingerprint="t1"))
        assert first != moved

    def test_tool_schema_change_resets_baseline(self):
        first = baseline_key(CacheMarkerConfig(enabled=True, capability="anthropic_cache_control", model_id="m1", tool_schema_fingerprint="t1"))
        moved = baseline_key(CacheMarkerConfig(enabled=True, capability="anthropic_cache_control", model_id="m1", tool_schema_fingerprint="t2"))
        assert first != moved

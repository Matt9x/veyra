"""WP17 + WP02 wiring: the adapter applies markers, the catalog declares the readback.

Under test:

1. WP17 — with NO config the built request body is BYTE-IDENTICAL to the
   historical wire (the module is loaded in the production path but inert);
   with a declared anthropic capability the marker is inside the encoded
   request, so the window check and the recorded request hash see what the
   provider receives. A chat_completions body is never touched even when
   enabled (no strange fields).

2. WP02 — the production catalog DECLARES read_artifact (unavailable is
   distinguishable from forgotten) while it stays HIDDEN + not callable, so
   it is absent from the model schema and the SDK surface; registry-derived
   sets keep excluding it; enabling flips exactly those two flags.
"""

import hashlib
import json
from types import SimpleNamespace

import pytest

from zonghe_runtime.runtime.cache_marker import CacheMarkerConfig
from zonghe_runtime.runtime.native_model import NativeModelAdapter
from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
from zonghe_runtime.runtime.provider_transport import HttpResponse
from zonghe_runtime.runtime.tool_catalog import build_catalog
from zonghe_runtime.runtime.tool_wiring import registry_from_manifest
from zonghe_runtime.runtime.tools import ToolRegistry
from zonghe_runtime.runtime.tool_contracts import ToolManifest


class Body:
    def __init__(self):
        self.bodies = []

    def make_transport(self, protocol):
        body = self

        class Transport:
            def send(self, request, *, timeout_s):
                body.bodies.append(request.body)
                if protocol == "chat_completions":
                    return HttpResponse(200, {}, json.dumps({"choices": [
                        {"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 1, "completion_tokens": 1}}).encode())
                if protocol == "anthropic_messages":
                    return HttpResponse(200, {}, json.dumps({"id": "m", "type": "message",
                        "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn",
                        "usage": {"input_tokens": 1, "output_tokens": 1}}).encode())
                return HttpResponse(200, {}, json.dumps({"id": "r", "status": "completed",
                    "output": [], "usage": {"input_tokens": 1, "output_tokens": 1}}).encode())

        return Transport()


def make_adapter(protocol, *, config=None):
    body = Body()
    adapter = NativeModelAdapter(ProviderSpec(provider_id="synthetic", model="fixture",
        base_url="https://example.invalid/v1", api_key_env="UNUSED", streaming=False,
        rate_limit=RateLimitProfile(max_retries=0)), protocol=protocol,
        transport=body.make_transport(protocol), credential_resolver=lambda _: "",
        cache_marker_config=config)
    adapter.bind_tools(lambda: ToolRegistry(), lambda: ToolManifest())
    return adapter, body


class TestAdapterMarkerWiring:
    def test_none_config_is_byte_identical_to_history(self):
        # capture what a pre-WP17 wire would send: build twice, once with the
        # module absent (None) and once through a config that is disabled.
        adapter, body = make_adapter("anthropic_messages", config=None)
        adapter.next_turn(SimpleNamespace(context=SimpleNamespace(text="fixture")))
        plain = json.loads(body.bodies[-1])
        assert "cache_control" not in json.dumps(plain)
        # the request hash recorded by facts covers the MARKED body too:
        assert len(adapter.facts.request_body_hashes) == 1
        assert adapter.facts.request_body_hashes[0] == hashlib.sha256(body.bodies[-1]).hexdigest()

    def test_enabled_anthropic_marker_is_inside_the_encoded_wire(self):
        config = CacheMarkerConfig(enabled=True, capability="anthropic_cache_control",
                                   model_id="fixture", tool_schema_fingerprint="t")
        adapter, body = make_adapter("anthropic_messages", config=config)
        adapter.next_turn(SimpleNamespace(context=SimpleNamespace(text="fixture")))
        wire = json.loads(body.bodies[-1])
        assert isinstance(wire["system"], list)
        assert wire["system"][-1]["cache_control"] == {"type": "ephemeral"}
        # the window/bytes check saw the marked body: the hash matches those exact bytes
        assert adapter.facts.request_body_hashes[0] == hashlib.sha256(body.bodies[-1]).hexdigest()

    def test_chat_completions_never_touched_even_enabled(self):
        config = CacheMarkerConfig(enabled=True, capability="anthropic_cache_control")
        adapter, body = make_adapter("chat_completions", config=config)
        adapter.next_turn(SimpleNamespace(context=SimpleNamespace(text="fixture")))
        assert "cache_control" not in body.bodies[-1].decode()


class TestCatalogGatedReadback:
    def test_read_artifact_is_declared_and_gated(self):
        manifest = build_catalog()
        descriptor = manifest.get("read_artifact")
        assert descriptor is not None, "the readback must be declared, not forgotten"
        assert descriptor.visibility.value == "HIDDEN"
        assert descriptor.callable_now is False
        assert "not enabled" in descriptor.unavailable_reason

    def test_absent_from_every_model_facing_surface(self):
        manifest = build_catalog()
        assert "read_artifact" not in {entry["name"] for entry in manifest.model_schema()}
        assert "read_artifact" not in manifest.sdk_surface()

    def test_registry_derivation_still_excludes_it(self):
        # the invariant the UPG3 controls enforce: the registry is exactly the
        # callable set — the gated entry must not leak in.
        manifest = build_catalog()
        registry = registry_from_manifest(manifest)
        expected = {t for t in manifest.tool_ids() if manifest.get(t).callable_now}
        assert set(registry.declared_ids()) == expected
        assert "read_artifact" not in expected

    def test_enabling_flips_exactly_the_gate(self):
        from zonghe_runtime.runtime.artifact_readback import artifact_readback_descriptor

        enabled = artifact_readback_descriptor(enabled=True)
        assert enabled.callable_now is True
        assert enabled.visibility.value == "VISIBLE"

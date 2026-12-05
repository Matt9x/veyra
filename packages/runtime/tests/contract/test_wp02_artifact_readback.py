"""WP02 (OPT03/OPT04): the artifact readback contract and the wire preview.

Under test:

1. WIRE PREVIEW -- a tool result that already carries the Core head/tail
   truncation marker keeps the marker (pointer + tail) after the wire layer's
   own clip; an unmarked oversized result keeps head AND tail; and the
   Runtime's own artifact pointer is always present when clipped.

2. READBACK PAGES -- head/middle/tail diagnostics are recoverable page by
   page; cross-task ids, the private mcp-raw namespace and out-of-range pages
   are refused without an existence leak; a disk write failure produces NO
   pointer; a partial capture is marked partial on every page.

3. DISCOVERY IS NOT ENABLEMENT -- the descriptor is inert (configured=False)
   by default, so the tool is not even offered to the model.
"""
import json
from types import SimpleNamespace

import pytest

from zonghe_runtime.runtime.artifact_readback import (
    ARTIFACT_READBACK_TOOL_ID,
    artifact_readback_descriptor,
    format_page_for_wire,
    read_artifact_page,
)
from zonghe_runtime.runtime.artifacts import ArtifactStore
from zonghe_runtime.runtime.model_turns import ModelAction, ModelTurnResult, ModelUsage, TurnTermination
from zonghe_runtime.runtime.native_model import NativeModelAdapter, _wire_preview
from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
from zonghe_runtime.runtime.provider_transport import HttpResponse
from zonghe_runtime.runtime.tools import ToolRegistry
from zonghe_runtime.runtime.tool_contracts import Visibility, ToolManifest

RUN = "run-wp02"


def make_store(tmp_path):
    return ArtifactStore(root=tmp_path / "artifacts")


def body_with_marker():
    """A 6KB tool result the Core layer already truncated head/tail with a pointer."""
    body = ("log ok\n" * 300) + "FATAL: connection refused\nrecovery: see footer"
    head, tail = body[:1500], body[-1500:]
    marker = ("\n...[truncated: showing head/tail; kept 3000 of %d bytes; "
              "full output artifact artifact:%s:cmd:1; request paginated readback (range)]\n"
              % (len(body.encode("utf-8")), RUN))
    return head + marker + tail


class TestWirePreview:
    def test_short_text_untouched(self):
        assert _wire_preview("short", "") == "short"

    def test_unmarked_oversized_keeps_head_and_tail_and_pointer(self):
        text = "A" * 3000 + "B" * 3000
        shown = _wire_preview(text, "artifact:" + RUN + ":x:1")
        assert "[WIRE_PREVIEW_TRUNCATED; artifact=" in shown
        assert shown.startswith("A")
        assert shown.rstrip().endswith("B")
        assert len(shown) < 3000  # bounded, not the whole 6KB

    def test_marked_text_keeps_marker_tail_and_double_pointer(self):
        text = body_with_marker()
        shown = _wire_preview(text, "artifact:" + RUN + ":cmd:1")
        assert "...[truncated: showing head/tail; kept 3000" in shown
        assert "FATAL: connection refused" in shown
        assert "recovery: see footer" in shown
        assert "[WIRE_PREVIEW_TRUNCATED; artifact=artifact:" + RUN + ":cmd:1]" in shown
        assert len(shown) < 3000

    def test_no_artifact_names_unavailable(self):
        shown = _wire_preview("x" * 5000, "")
        assert "[WIRE_PREVIEW_TRUNCATED; artifact=UNAVAILABLE]" in shown


class TestReadbackPages:
    def test_head_middle_tail_recoverable_by_pages(self, tmp_path):
        store = make_store(tmp_path)
        artifact_id = "artifact:" + RUN + ":cmd:1"
        content = "HEAD-DIAG " + ("m" * 3000) + " MID-DIAG " + ("n" * 3000) + " TAIL-FATAL"
        pointer = store.store(artifact_id=artifact_id, stream="combined", content=content)
        assert pointer is not None
        page1 = read_artifact_page(store, run_id=RUN, artifact_id=artifact_id, offset=0, limit=1000)
        assert page1["status"] == "OK" and page1["more"] and page1["content"].startswith("HEAD-DIAG")
        page2 = read_artifact_page(store, run_id=RUN, artifact_id=artifact_id, offset=page1["next_offset"], limit=1000)
        assert page2["status"] == "OK" and page2["more"]
        last = page2
        while last["more"]:
            last = read_artifact_page(store, run_id=RUN, artifact_id=artifact_id, offset=last["next_offset"], limit=1000)
        assert "TAIL-FATAL" in last["content"] and not last["more"]

    def test_cross_task_artifact_is_refused_without_existence_leak(self, tmp_path):
        store = make_store(tmp_path)
        foreign = "artifact:other-run:cmd:1"
        store.store(artifact_id=foreign, stream="combined", content="secret")
        page = read_artifact_page(store, run_id=RUN, artifact_id=foreign, offset=0)
        assert page["status"] == "REFUSED" and page["not_started"]
        assert page["reason"] == "UNKNOWN_ARTIFACT"  # same shape as unknown: no leak
        assert page["content"] == ""

    def test_private_raw_namespace_is_refused(self, tmp_path):
        store = make_store(tmp_path)
        page = read_artifact_page(store, run_id=RUN, artifact_id="mcp-raw:64hex", offset=0)
        assert page["status"] == "REFUSED" and page["reason"] == "PRIVATE_RAW_REFUSED"

    def test_range_beyond_end_is_typed(self, tmp_path):
        store = make_store(tmp_path)
        artifact_id = "artifact:" + RUN + ":a:1"
        store.store(artifact_id=artifact_id, stream="combined", content="small")
        page = read_artifact_page(store, run_id=RUN, artifact_id=artifact_id, offset=99999)
        assert page["status"] == "REFUSED" and page["reason"] == "RANGE_BEYOND_END"

    def test_unknown_artifact_is_typed(self, tmp_path):
        store = make_store(tmp_path)
        page = read_artifact_page(store, run_id=RUN, artifact_id="artifact:" + RUN + ":none:1", offset=0)
        assert page["status"] == "REFUSED" and page["reason"] == "UNKNOWN_ARTIFACT"

    def test_invalid_arguments_are_typed(self, tmp_path):
        store = make_store(tmp_path)
        artifact_id = "artifact:" + RUN + ":a:1"
        store.store(artifact_id=artifact_id, stream="combined", content="x")
        for bad in ({"offset": "0"}, {"offset": 0, "limit": "big"}):
            page = read_artifact_page(store, run_id=RUN, artifact_id=artifact_id, **bad)
            assert page["status"] == "REFUSED" and page["reason"] == "INVALID_REQUEST"

    def test_disk_write_failure_produces_no_pointer(self, tmp_path):
        calls = []

        def broken_write(artifact_id, content):
            calls.append(artifact_id)
            raise OSError("disk full")
        store = ArtifactStore(root=tmp_path / "art", write=broken_write)
        with pytest.raises(OSError):
            store.store(artifact_id="artifact:" + RUN + ":x:1", stream="combined", content="y")
        assert calls  # the write was attempted
        page = read_artifact_page(store, run_id=RUN, artifact_id="artifact:" + RUN + ":x:1", offset=0)
        assert page["status"] == "REFUSED" and page["reason"] == "UNKNOWN_ARTIFACT"

    def test_partial_capture_is_marked_on_every_page(self, tmp_path):
        store = make_store(tmp_path)
        artifact_id = "artifact:" + RUN + ":x:1"
        pointer = store.store(artifact_id=artifact_id, stream="stdout", content="partial body",
                              partial=True, total_bytes=999999)
        assert pointer is not None and pointer.partial
        for offset in (0, 5):
            page = read_artifact_page(store, run_id=RUN, artifact_id=artifact_id, offset=offset)
            assert page["status"] == "OK" and page["partial_capture"] is True

    def test_wire_payload_is_deterministic_json(self, tmp_path):
        store = make_store(tmp_path)
        artifact_id = "artifact:" + RUN + ":a:1"
        store.store(artifact_id=artifact_id, stream="combined", content="pageable")
        page = read_artifact_page(store, run_id=RUN, artifact_id=artifact_id, offset=0)
        wire = format_page_for_wire(page)
        assert json.loads(wire) == page  # round-trips, sorted keys


class TestDescriptorGate:
    def test_default_descriptor_is_inert(self):
        descriptor = artifact_readback_descriptor()
        assert descriptor.tool_id == ARTIFACT_READBACK_TOOL_ID
        assert descriptor.effect_class.value == "PURE_READ"
        assert descriptor.configured is False
        assert descriptor.callable_now is False  # not offered to the model at all

    def test_enabled_descriptor_is_callable_and_visible(self):
        descriptor = artifact_readback_descriptor(enabled=True)
        assert descriptor.callable_now is True
        assert descriptor.visibility is Visibility.VISIBLE

    def test_disabled_tool_is_absent_from_the_model_schema(self):
        manifest = ToolManifest((artifact_readback_descriptor(),))
        assert ARTIFACT_READBACK_TOOL_ID not in {entry["name"] for entry in manifest.model_schema()}

    def test_manifest_validation_accepts_a_well_formed_page_call(self):
        descriptor = artifact_readback_descriptor(enabled=True)
        manifest = ToolManifest((descriptor,))
        verdict = manifest.validate(ARTIFACT_READBACK_TOOL_ID,
                                    {"artifact_id": "artifact:" + RUN + ":a:1", "offset": 0, "limit": 512})
        assert verdict.ok


class TestAdapterWireIntegration:
    def test_tool_result_preview_names_the_artifact(self):
        captured = {}

        class Transport:
            def send(self, request, *, timeout_s):
                captured["body"] = request.body
                return HttpResponse(200, {}, json.dumps({"choices": [
                    {"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1}}).encode())

        model = NativeModelAdapter(ProviderSpec(provider_id="synthetic", model="fixture",
            base_url="https://example.invalid/v1", api_key_env="UNUSED", streaming=False,
            rate_limit=RateLimitProfile(max_retries=0)), transport=Transport(),
            credential_resolver=lambda _: "")
        model.bind_tools(lambda: ToolRegistry(), lambda: ToolManifest())
        action = ModelAction("call-1", "run_command", {}, "digest", "binding")
        # A completed assistant batch, then its tool result: the wire preview
        # applies to history groups, so the batch must exist for the result to ride.
        assistant = ModelTurnResult("t1", "chat_completions", TurnTermination.ACTIONS, "", (action,), ModelUsage())
        model._history.append(("assistant", assistant))
        model.record_tool_result(action, body_with_marker(), "artifact:" + RUN + ":cmd:1")
        model.next_turn(SimpleNamespace(context=SimpleNamespace(text="fixture")))
        wire_text = captured["body"].decode("utf-8", errors="replace")
        assert "FATAL: connection refused" in wire_text
        assert "recovery: see footer" in wire_text
        assert "[WIRE_PREVIEW_TRUNCATED; artifact=artifact:" + RUN + ":cmd:1]" in wire_text

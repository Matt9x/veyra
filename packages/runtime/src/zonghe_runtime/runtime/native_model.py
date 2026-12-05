"""Production HTTP/SSE adapters for model contract v2, with no authority of their own."""
import hashlib
import json
import threading
import uuid
from copy import deepcopy
from dataclasses import replace as dataclass_replace
from urllib.parse import urlsplit
from .model_turns import (ModelAction, ModelTurnResult, ModelUsage, TurnTermination,
    CONTROL_DESCRIPTORS, CONTROL_IDS, classify_incomplete_termination, descriptor_binding, arguments_digest)
from .model_window import ModelWindow, check_wire_window
from .cache_marker import OPENAI_CACHE_ROUTES, apply_cache_markers, canonical_openai_tools
from .tool_catalog import CATALOG_ENVELOPES, CATALOG_ENVELOPE_IDS
from .tool_contracts import ToolManifest, ToolArgumentError
from .provider_transport import HttpRequest, CancellableTransport
from .providers import ProviderFailure, ProviderFailureKind, UsageTelemetry, contains_image_echo, credential_for, redact
from .openai_compatible import ProviderCallFacts, _parse_retry_after
from .protocols import WireProtocol
from .budgeted_model import BudgetedTransport, NormalizedModelUsage, reserve_active_window_gate
from .native_repair import (CompleteControlHistoryV1, HostModelDeclarationV1, HEX64_PATTERN,
    ModelContinuationFactV1, ModelTurnRecoveryV1, actions_public_digest, canonical_bytes,
    canonical_equal, declaration_spec_mismatch, endpoint_digest_of)

PROTOCOLS = frozenset(protocol.value for protocol in WireProtocol)

def validate_reasoning_capability(value, protocol):
    """Only host-declared public-summary support; never infer a model capability."""
    if value is None:return {}
    if type(value) is not dict:raise ValueError("reasoning capability object required")
    allowed = {"openai_responses":{"responses_summary":("auto","concise","detailed")},
        "chat_completions":{"chat_summary_field":("reasoning_content","reasoning")},
        "anthropic_messages":{}}[protocol]
    if protocol != "anthropic_messages":
        allowed["reasoning_effort"] = ("none", "minimal", "low", "medium", "high", "xhigh")
    if any(key not in allowed or type(item) is not str or item not in allowed[key] for key,item in value.items()):
        raise ValueError("unsupported reasoning capability")
    return dict(value)

def _redact_joined_fields(fields, secrets):
    """Sanitize one public logical channel without altering opaque protocol fields."""
    raw="".join(owner[field] for owner,field in fields)
    intervals=[]
    for secret in secrets:
        start=raw.find(secret)
        while start>=0:
            intervals.append((start,start+len(secret)))
            start=raw.find(secret,start+len(secret))
    merged=[]
    for left,right in sorted(intervals):
        if merged and left<=merged[-1][1]:merged[-1]=(merged[-1][0],max(right,merged[-1][1]))
        else:merged.append((left,right))
    offset=0
    for owner,field in fields:
        end=offset+len(owner[field]);position=offset;parts=[]
        for left,right in merged:
            if right<=position:continue
            if left>=end:break
            if position<left:parts.append(raw[position:left])
            if offset<=left:parts.append("[REDACTED]")
            position=min(end,right)
        if position<end:parts.append(raw[position:end])
        owner[field]="".join(parts);offset=end

def strict_json(text):
    def pairs(items):
        out = {}
        for key, value in items:
            if key in out: raise ValueError("duplicate JSON key")
            out[key] = value
        return out
    def constant(_value): raise ValueError("nonfinite JSON number")
    return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)

def measured(value):
    return value if type(value) is int and value >= 0 else None


class _TurnRecognition:
    """G01 slice A: request-scoped closed-shape recognition (DESIGN §5).

    The fact is produced by THIS parser's own pass over the raw wire — the
    original decoding decisions below are never widened by it. Chat recognition
    is the closed plain/SSE shape allowlist; the non-chat protocols recognize
    only the supported content kinds and mark signed/redacted/encrypted private
    state. A collector that never saw the whole capture can never claim NONE.
    """

    _PLAIN_META = frozenset({"id", "object", "created", "model", "system_fingerprint", "service_tier"})
    _ANTHROPIC_EVENTS = frozenset({"message_start", "content_block_start", "content_block_delta",
                                   "content_block_stop", "message_delta", "message_stop", "ping", "error"})
    _RESPONSES_EVENTS = frozenset({"response.output_item.added", "response.function_call_arguments.delta",
        "response.function_call_arguments.done", "response.output_item.done",
        "response.reasoning_summary_text.delta", "response.reasoning_summary_text.done",
        "response.output_text.delta", "response.output_text.done", "response.completed",
        "response.incomplete", "response.failed", "response.created", "response.in_progress",
        "response.queued", "response.content_part.added", "response.content_part.done",
        "response.refusal.delta", "response.refusal.done", "response.reasoning_summary_part.added",
        "response.reasoning_summary_part.done", "response.reasoning_text.delta",
        "response.reasoning_text.done", "response.output_text.annotation.added", "error"})

    def __init__(self, *, protocol, contract, summary_field):
        self._protocol = protocol
        self._contract = contract
        self._summary_field = summary_field
        self._unrecognized = None
        self._private_kinds = []
        self._capture_walked = False
        self._role = None
        self._role_is_assistant = False
        self._finish_values = []
        self._done_seen = False
        self._calls = {}

    def _degrade(self, reason):
        if self._unrecognized is None:
            self._unrecognized = reason

    def _private(self, kind):
        if kind not in self._private_kinds:
            self._private_kinds.append(kind)

    # -- chat_completions: closed plain envelope -------------------------------------

    def observe_plain(self, data):
        if not isinstance(data, dict) or set(data) - (self._PLAIN_META | {"choices", "usage"}):
            self._degrade("UNRECOGNIZED_SHAPE"); return
        usage = data.get("usage")
        if usage is not None and not isinstance(usage, dict):
            self._degrade("UNRECOGNIZED_SHAPE")
        choices = data.get("choices")
        if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
            self._degrade("UNRECOGNIZED_SHAPE"); return
        choice = choices[0]
        if set(choice) - {"index", "message", "finish_reason", "logprobs"}:
            self._degrade("UNRECOGNIZED_SHAPE")
        if "logprobs" in choice and choice["logprobs"] is not None:
            self._degrade("UNRECOGNIZED_SHAPE")
        if "index" in choice and (type(choice["index"]) is not int or choice["index"] != 0):
            self._degrade("UNRECOGNIZED_SHAPE")
        finish = choice.get("finish_reason")
        if finish is not None:
            if not isinstance(finish, str):
                self._degrade("UNRECOGNIZED_SHAPE")
            else:
                self._finish_values.append(finish)
        message_keys = {"role", "content", "tool_calls", "refusal"}
        if self._summary_field:
            message_keys.add(self._summary_field)
        message = choice.get("message")
        if not isinstance(message, dict) or set(message) - message_keys:
            self._degrade("UNRECOGNIZED_SHAPE"); return
        if message.get("role") != "assistant":
            self._degrade("UNRECOGNIZED_SHAPE")
        else:
            self._role = "assistant"; self._role_is_assistant = True
        refusal = message.get("refusal")
        if refusal is not None and refusal != "":
            self._degrade("UNRECOGNIZED_SHAPE")
        content = message.get("content")
        if content is not None and not isinstance(content, str):
            self._degrade("UNRECOGNIZED_SHAPE")
        seen_ids = set()
        for order, call in enumerate(message.get("tool_calls") or []):
            if not isinstance(call, dict) or set(call) - {"id", "type", "function"}:
                self._degrade("UNRECOGNIZED_SHAPE"); continue
            if call.get("type") != "function" or not isinstance(call.get("id"), str) or not call["id"]:
                self._degrade("UNRECOGNIZED_SHAPE"); continue
            if call["id"] in seen_ids:
                self._degrade("UNRECOGNIZED_SHAPE")
            seen_ids.add(call["id"])
            function = call.get("function")
            if not isinstance(function, dict) or set(function) - {"name", "arguments"}:
                self._degrade("UNRECOGNIZED_SHAPE"); continue
            if not isinstance(function.get("name"), str) or not function["name"]:
                self._degrade("UNRECOGNIZED_SHAPE")
            if not isinstance(function.get("arguments"), str):
                self._degrade("UNRECOGNIZED_SHAPE")
            slot = self._calls.setdefault(order, {"id": None, "name": None, "parts": []})
            slot["id"], slot["name"] = call["id"], function.get("name")
            slot["parts"].append(function.get("arguments") or "")

    # -- chat_completions: closed SSE frame sequence ---------------------------------

    def observe_stream_line(self, text):
        if self._protocol != "chat_completions":
            return
        stripped = text.strip()
        if not stripped or stripped.startswith(":") or text.startswith("data:"):
            return
        self._degrade("UNRECOGNIZED_SHAPE")

    def observe_stream_frame(self, raw, event_type):
        if self._protocol != "chat_completions":
            self._observe_private_frame(raw, event_type)
            return
        if event_type:
            self._degrade("UNRECOGNIZED_SHAPE")
        if self._done_seen:
            self._degrade("UNRECOGNIZED_SHAPE"); return
        if raw.strip() == "[DONE]":
            self._done_seen = True; return
        try:
            value = strict_json(raw)
        except Exception:
            self._degrade("UNRECOGNIZED_SHAPE"); return
        if not isinstance(value, dict):
            self._degrade("UNRECOGNIZED_SHAPE"); return
        if set(value) - (self._PLAIN_META | {"choices", "usage"}):
            self._degrade("UNRECOGNIZED_SHAPE")
        usage = value.get("usage")
        if usage is not None and not isinstance(usage, dict):
            self._degrade("UNRECOGNIZED_SHAPE")
        choices = value.get("choices", [])
        if not isinstance(choices, list):
            self._degrade("UNRECOGNIZED_SHAPE"); return
        for choice in choices:
            if not isinstance(choice, dict) or set(choice) - {"index", "delta", "finish_reason", "logprobs"}:
                self._degrade("UNRECOGNIZED_SHAPE"); continue
            index = choice.get("index", 0)
            if type(index) is not int or index != 0:
                self._degrade("UNRECOGNIZED_SHAPE")
            if "logprobs" in choice and choice["logprobs"] is not None:
                self._degrade("UNRECOGNIZED_SHAPE")
            finish = choice.get("finish_reason")
            if finish is not None:
                if not isinstance(finish, str) or finish not in ("tool_calls", "stop"):
                    self._degrade("UNRECOGNIZED_SHAPE")
                else:
                    self._finish_values.append(finish)
            delta = choice.get("delta") or {}
            if not isinstance(delta, dict):
                self._degrade("UNRECOGNIZED_SHAPE"); continue
            delta_keys = {"role", "content", "tool_calls", "refusal"}
            if self._summary_field:
                delta_keys.add(self._summary_field)
            if set(delta) - delta_keys:
                self._degrade("UNRECOGNIZED_SHAPE")
            role = delta.get("role")
            if role is not None:
                if self._role is None:
                    self._role = role
                elif role != self._role:
                    self._degrade("UNRECOGNIZED_SHAPE")
                if role == "assistant":
                    self._role_is_assistant = True
            if "content" in delta and delta["content"] is not None and not isinstance(delta["content"], str):
                self._degrade("UNRECOGNIZED_SHAPE")
            refusal = delta.get("refusal")
            if refusal is not None and refusal != "":
                self._degrade("UNRECOGNIZED_SHAPE")
            for call in delta.get("tool_calls") or []:
                if not isinstance(call, dict) or set(call) - {"index", "id", "type", "function"}:
                    self._degrade("UNRECOGNIZED_SHAPE"); continue
                if call.get("type") not in (None, "function"):
                    # The plain path pins type to "function"; the stream path does too.
                    self._degrade("UNRECOGNIZED_SHAPE"); continue
                call_index = call.get("index")
                if type(call_index) is not int or call_index < 0:
                    self._degrade("UNRECOGNIZED_SHAPE"); continue
                slot = self._calls.setdefault(call_index, {"id": None, "name": None, "parts": []})
                if call.get("id") is not None:
                    if not isinstance(call["id"], str) or not call["id"]:
                        self._degrade("UNRECOGNIZED_SHAPE")
                    elif slot["id"] is not None and slot["id"] != call["id"]:
                        self._degrade("UNRECOGNIZED_SHAPE")
                    else:
                        slot["id"] = call["id"]
                function = call.get("function")
                if function is not None:
                    if not isinstance(function, dict) or set(function) - {"name", "arguments"}:
                        self._degrade("UNRECOGNIZED_SHAPE"); continue
                    if function.get("name") is not None:
                        if not isinstance(function["name"], str) or not function["name"]:
                            self._degrade("UNRECOGNIZED_SHAPE")
                        elif slot["name"] is not None and slot["name"] != function["name"]:
                            self._degrade("UNRECOGNIZED_SHAPE")
                        else:
                            slot["name"] = function["name"]
                    if isinstance(function.get("arguments"), str):
                        slot["parts"].append(function["arguments"])

    # -- non-chat: recognized content kinds and private state ------------------------

    def _observe_private_frame(self, raw, event_type):
        try:
            value = strict_json(raw)
        except Exception:
            self._degrade("UNRECOGNIZED_SHAPE"); return
        if not isinstance(value, dict):
            self._degrade("UNRECOGNIZED_SHAPE"); return
        kind = value.get("type", event_type)
        if self._protocol == "anthropic_messages":
            if kind not in self._ANTHROPIC_EVENTS:
                self._degrade("UNRECOGNIZED_SHAPE"); return
            if kind == "content_block_start":
                self._observe_anthropic_block(value.get("content_block") or {})
            elif kind == "content_block_delta":
                dtype = (value.get("delta") or {}).get("type")
                if dtype == "signature_delta":
                    self._private("ANTHROPIC_SIGNED_THINKING")
                elif dtype not in ("text_delta", "thinking_delta", "input_json_delta"):
                    self._degrade("UNRECOGNIZED_SHAPE")
        else:
            if kind not in self._RESPONSES_EVENTS:
                self._degrade("UNRECOGNIZED_SHAPE"); return
            if kind in ("response.output_item.added", "response.output_item.done"):
                self._observe_responses_item(value.get("item") or {})

    def _observe_anthropic_block(self, block):
        if not isinstance(block, dict):
            self._degrade("UNRECOGNIZED_SHAPE"); return
        kind = block.get("type")
        if kind == "redacted_thinking":
            self._private("ANTHROPIC_REDACTED_THINKING")
        elif kind in ("text", "tool_use", "thinking"):
            if kind == "thinking" and block.get("signature"):
                self._private("ANTHROPIC_SIGNED_THINKING")
        else:
            self._degrade("UNRECOGNIZED_SHAPE")

    def _observe_responses_item(self, item):
        if not isinstance(item, dict):
            self._degrade("UNRECOGNIZED_SHAPE"); return
        kind = item.get("type")
        if kind == "reasoning":
            if item.get("encrypted_content"):
                self._private("RESPONSES_ENCRYPTED_ITEM")
        elif kind not in ("message", "function_call"):
            self._degrade("UNRECOGNIZED_SHAPE")

    def observe_capture(self, output):
        """Walk the actual capture (`_protocol_output`) once, at finalize time."""
        self._capture_walked = True
        for item in output:
            if self._protocol == "anthropic_messages":
                self._observe_anthropic_block(item)
            else:
                self._observe_responses_item(item)

    # -- the fact ----------------------------------------------------------------------

    def _fact(self, requirement, recognition, reason, complete_parser, actions_digest):
        return ModelContinuationFactV1(requirement=requirement, contract=self._contract,
            recognition=recognition, reason=reason, private_kinds=sorted(self._private_kinds),
            complete_parser=complete_parser, public_actions_digest=actions_digest)

    def _chat_action_problem(self, actions):
        if not self._role_is_assistant:
            return "UNRECOGNIZED_SHAPE"
        if len(self._finish_values) != 1 or self._finish_values[0] != ("tool_calls" if actions else "stop"):
            return "UNRECOGNIZED_SHAPE"
        slots = [self._calls[key] for key in sorted(self._calls)]
        if len(slots) != len(actions):
            return "CAPTURE_INCONSISTENT"
        for slot, action in zip(slots, actions):
            if slot["id"] != action.call_id or slot["name"] != action.tool_id:
                return "CAPTURE_INCONSISTENT"
            try:
                arguments = strict_json("".join(slot["parts"]))
            except Exception:
                return "UNRECOGNIZED_SHAPE"
            if not canonical_equal(arguments, action.arguments):
                return "CAPTURE_INCONSISTENT"
        return None

    def finalize(self, *, actions, complete, capture):
        """The collector-produced fact; a caller-supplied flag can never mint NONE."""
        actions_digest = actions_public_digest(actions)
        if self._protocol == "chat_completions":
            if not complete:
                return self._fact("UNKNOWN", "INCOMPLETE", "INCOMPLETE_PARSE", False, actions_digest)
            if self._unrecognized is not None:
                return self._fact("UNKNOWN", "UNRECOGNIZED", self._unrecognized, False, actions_digest)
            problem = self._chat_action_problem(actions)
            if problem is not None:
                return self._fact("UNKNOWN", "UNRECOGNIZED", problem, False, actions_digest)
            if self._contract != "chat_public_history_v1":
                return self._fact("UNKNOWN", "COMPLETE", "UNSUPPORTED_PUBLIC_CONTRACT", True, actions_digest)
            return self._fact("NONE", "COMPLETE", "CONTRACT_COMPLETE", True, actions_digest)
        if not complete:
            return self._fact("UNKNOWN", "INCOMPLETE", "INCOMPLETE_PARSE", False, actions_digest)
        self.observe_capture(capture)
        if self._unrecognized is not None:
            return self._fact("UNKNOWN", "UNRECOGNIZED", self._unrecognized, False, actions_digest)
        if not self._capture_walked:
            return self._fact("UNKNOWN", "UNRECOGNIZED", "CAPTURE_INCONSISTENT", False, actions_digest)
        if self._contract != "native_private_continuation_v1" or self._private_kinds == []:
            return self._fact("UNKNOWN", "COMPLETE", "UNSUPPORTED_PUBLIC_CONTRACT", True, actions_digest)
        return self._fact("PRIVATE_REQUIRED", "COMPLETE", "PRIVATE_PRESENT", True, actions_digest)

# WP02 (OPT03): the wire preview is the LAST display budget, and it must not
# spend the tail. The Core tool layer's UPG9.3 marker already holds the head
# AND the tail with the recovery pointer in the middle; clipping such a text
# to its first N chars destroys exactly the tail diagnostics and the pointer.
_WIRE_PREVIEW_BUDGET = 2048
_CORE_MARKER = "...[truncated: showing head/tail; kept "


class _ControlResult:
    """One durable Core finish decision riding the in-memory wire history.

    The canonical text is the complete Core result JSON exactly as committed;
    it never passes through the ordinary durable clip or the wire preview, and
    it stays non-omittable until a successor batch names it through
    ``preceding_control_result_id`` (DESIGN §6).
    """

    __slots__ = ("control_result_id", "call_id", "canonical", "control")

    def __init__(self, control_result_id, call_id, canonical, control):
        self.control_result_id = control_result_id
        self.call_id = call_id
        self.canonical = canonical
        self.control = control

def _durable_text(text, limit=65536):
    """The durable history copy: head/tail, so the newest error survives."""
    value = str(text)
    if len(value) <= limit:
        return value
    half = max(1, (limit - 80) // 2)
    return value[:half] + "\n[DURABLE_HISTORY_CLIPPED; kept head/tail]\n" + value[-half:]

def _wire_preview(text, artifact_id, budget=_WIRE_PREVIEW_BUDGET):
    """One bounded preview of a tool result for the wire, head AND tail.

    If the text already carries the Core head/tail marker, the marker is kept
    intact (it names the kept/total bytes and possibly the artifact pointer)
    and the two sides are re-bounded around it. Otherwise a plain head/tail
    cut is taken. Either way the Runtime's own pointer line is present, so
    the model can always name the artifact for a paginated readback.
    """
    value = str(text)
    if len(value) <= budget:
        return value
    pointer = "[WIRE_PREVIEW_TRUNCATED; artifact=" + (artifact_id or "UNAVAILABLE") + "]"
    start = value.rfind(_CORE_MARKER)
    if start >= 0:
        # Keep the whole marker (it ends at the first ']' after the clause)
        # plus bounded head and tail around it.
        end = value.find("]\n", start)
        marker_end = end + 2 if end >= 0 else min(len(value), start + 400)
        marker = value[start:marker_end]
        head, tail = value[:start], value[marker_end:]
        side = max(1, (budget - len(marker) - len(pointer) - 2) // 2)
        return head[:side] + marker + "\n" + pointer + "\n" + (tail[-side:] if side else "")
    half = max(1, (budget - len(pointer) - 2) // 2)
    return value[:half] + "\n" + pointer + "\n" + value[-half:]


class _ResponsesAssembly:
    """Reconcile only observed output slots with the provider's final snapshot."""

    TERMINALS = {"response.completed", "response.incomplete", "response.failed"}
    LIFECYCLE = {"response.created", "response.queued", "response.in_progress"}
    ITEM_EVENTS = {"response.output_item.added", "response.output_item.done"}
    TEXT_EVENTS = {"response.output_text.delta", "response.output_text.done",
                   "response.refusal.delta", "response.refusal.done",
                   "response.content_part.added", "response.content_part.done",
                   "response.output_text.annotation.added"}
    REASONING_EVENTS = {"response.reasoning_summary_part.added", "response.reasoning_summary_part.done",
                        "response.reasoning_summary_text.delta", "response.reasoning_summary_text.done",
                        "response.reasoning_text.delta", "response.reasoning_text.done"}
    ARGUMENT_EVENTS = {"response.function_call_arguments.delta", "response.function_call_arguments.done"}

    def __init__(self, adapter):
        self.adapter = adapter
        self.response_id = None
        self.sequence = -1
        self.slots = {}
        self.ids = set()
        self.calls = set()

    def _refuse(self, reason):
        raise self.adapter._failure(reason)

    def _identify(self, document):
        identity = document.get("id") if isinstance(document, dict) else None
        if not isinstance(identity, str) or not identity or self.response_id not in (None, identity):
            self._refuse("RESPONSE_ID_MISMATCH")
        self.response_id = identity

    def _index(self, value, key):
        index = value.get(key)
        if type(index) is not int or not 0 <= index < 256:
            self._refuse("INVALID_RESPONSE_INDEX")
        return index

    def observe(self, kind, value):
        sequence = value.get("sequence_number")
        if sequence is not None:
            if type(sequence) is not int or sequence <= self.sequence:
                self._refuse("RESPONSE_SEQUENCE_MISMATCH")
            self.sequence = sequence
        if kind in self.LIFECYCLE:
            document = value.get("response")
            self._identify(document)
            self.adapter._attempt_has_content |= bool(document.get("output"))
            return
        index = self._index(value, "output_index")
        if kind == "response.output_item.added":
            item = value.get("item")
            identity = self.adapter._response_item(item)
            if index in self.slots or identity[0] in self.ids:
                self._refuse("DUPLICATE_RESPONSE_ITEM")
            self.ids.add(identity[0])
            if item["type"] == "function_call":
                if item["call_id"] in self.calls:
                    self._refuse("INVALID_CALL_ID")
                self.calls.add(item["call_id"])
            self.slots[index] = {"seed": item, "done": None, "arguments": item.get("arguments", ""),
                                 "arguments_done": False, "parts": {}}
            if item["type"] != "message" or item["content"]:
                self.adapter._attempt_has_content = True
            return
        slot = self.slots.get(index)
        if slot is None or slot["done"] is not None:
            self._refuse("UNOPENED_RESPONSE_ITEM")
        seed = slot["seed"]
        if kind == "response.output_item.done":
            item = value.get("item")
            final = self.adapter._response_item(item)
            head = self.adapter._response_item(seed)
            identity_fields = 4 if seed["type"] == "function_call" else 2
            if final[:identity_fields] != head[:identity_fields]:
                self._refuse("RESPONSE_ITEM_CHANGED")
            if seed["type"] == "function_call" and (
                (slot["arguments_done"] and slot["arguments"] != item["arguments"])
                or not item["arguments"].startswith(slot["arguments"])
            ):
                self._refuse("ARGUMENTS_CHANGED")
            if seed["type"] == "message":
                self._check_message(slot, item)
            slot["done"] = item
            return
        if value.get("item_id") != seed["id"]:
            self._refuse("RESPONSE_ITEM_ID_MISMATCH")
        if kind in self.ARGUMENT_EVENTS and seed["type"] == "function_call":
            self._arguments(slot, kind, value)
        elif kind in self.TEXT_EVENTS and seed["type"] == "message":
            self._text(slot, index, kind, value)
        elif kind in self.REASONING_EVENTS and seed["type"] == "reasoning":
            self.adapter._attempt_has_content = True
        else:
            self._refuse("UNSUPPORTED_RESPONSE_EVENT")

    def _arguments(self, slot, kind, value):
        if slot["arguments_done"] or value.get("name", slot["seed"]["name"]) != slot["seed"]["name"]:
            self._refuse("ARGUMENTS_CHANGED")
        if kind.endswith(".delta"):
            fragment = value.get("delta")
            if not isinstance(fragment, str):
                self._refuse("INVALID_ARGUMENT_DELTA")
            slot["arguments"] += fragment
        else:
            arguments = value.get("arguments")
            if not isinstance(arguments, str) or not arguments.startswith(slot["arguments"]):
                self._refuse("ARGUMENTS_CHANGED")
            slot["arguments"] = arguments
            slot["arguments_done"] = True

    def _text(self, slot, index, kind, value):
        part_index = self._index(value, "content_index")
        if kind == "response.output_text.annotation.added":
            return
        if kind.startswith("response.content_part."):
            category, text = self.adapter._response_part(value.get("part"))
        else:
            category = "refusal" if kind.startswith("response.refusal.") else "output_text"
            field = "delta" if kind.endswith(".delta") else "refusal" if category == "refusal" else "text"
            text = value.get(field)
            if not isinstance(text, str):
                self._refuse("INVALID_TEXT_EVENT")

        part = slot["parts"].setdefault(part_index, {"kind": category, "seen": "", "done": None, "emitted": 0})
        if part["kind"] != category:
            self._refuse("RESPONSE_CONTENT_CHANGED")
        if kind.endswith(".done"):
            if not text.startswith(part["seen"]) or part["done"] not in (None, text):
                self._refuse("RESPONSE_CONTENT_CHANGED")
            part["done"] = text
        else:
            if part["done"] is not None or (kind.endswith(".added") and part["seen"]):
                self._refuse("EVENT_AFTER_RESPONSE_PART")
            part["seen"] += text
            if category == "output_text":
                self.adapter._public(("text", index, part_index), text, phase=slot["seed"].get("phase"))
                part["emitted"] += len(text)
        self.adapter._attempt_has_content |= bool(text) or category == "refusal"

    def _check_message(self, slot, item):
        for index, part in slot["parts"].items():
            if index >= len(item["content"]):
                self._refuse("RESPONSE_CONTENT_MISSING")
            kind, text = self.adapter._response_part(item["content"][index])
            if kind != part["kind"] or not text.startswith(part["seen"]) or part["done"] not in (None, text):
                self._refuse("RESPONSE_CONTENT_CHANGED")

    def complete(self, kind, document):
        self._identify(document)
        if document.get("status") != kind.rsplit(".", 1)[1]:
            self._refuse("RESPONSE_TERMINAL_MISMATCH")
        output = self.adapter._response_output(document)
        successful = kind == "response.completed"
        for index, item in enumerate(output):
            slot = self.slots.get(index)
            if slot is None:
                if successful and item["type"] == "function_call":
                    self._refuse("UNVERIFIED_RESPONSE_CALL")
                continue
            seed = slot["seed"]
            if (item["id"], item["type"]) != (seed["id"], seed["type"]):
                self._refuse("RESPONSE_ITEM_CHANGED")
            if slot["done"] is not None:
                observed = self.adapter._response_item(slot["done"])
                final = self.adapter._response_item(item)
                if item["type"] == "reasoning" and observed[2] is None:
                    # Some streams deliver the opaque blob only in the terminal.
                    observed = (*observed[:2], final[2], observed[3])
                if final != observed:
                    self._refuse("RESPONSE_TERMINAL_ITEM_MISMATCH")
            if item["type"] == "function_call":
                if (item["call_id"], item["name"]) != (seed["call_id"], seed["name"]):
                    self._refuse("RESPONSE_TERMINAL_CALL_MISMATCH")
                if successful and (slot["done"] is None or not slot["arguments_done"]):
                    self._refuse("UNFINISHED_ARGUMENTS")
            elif item["type"] == "message":
                self._check_message(slot, item)
        if successful and any(index >= len(output) or slot["done"] is None
                              for index, slot in self.slots.items()):
            self._refuse("UNFINISHED_RESPONSE_ITEM")
        return document

    def emit_remaining_text(self, index, part_index, text, phase):
        slot = self.slots.get(index)
        emitted = 0 if slot is None else slot["parts"].get(part_index, {}).get("emitted", 0)
        self.adapter._public(("text", index, part_index), text[emitted:], phase=phase)


class NativeModelAdapter:
    contract_version = 2
    def __init__(self, spec, *, protocol="chat_completions", transport=None,
                 credential_resolver=None, max_output_bytes=1 << 20, max_actions=32,
                 max_output_tokens=4096, on_presentation=None, max_input_bytes=1 << 20,
                 window=None, cache_marker_config=None, openai_prompt_cache=False, on_activity=None, reasoning_capability=None,
                 vision_deployment=None,
                 cache_measurement_source=None,
                 host_declaration=None, production_wire=False):
        if protocol not in PROTOCOLS: raise ValueError("unknown native wire protocol")
        if type(max_output_bytes) is not int or not 1 <= max_output_bytes <= 8 << 20: raise ValueError("finite output bound required")
        if type(max_actions) is not int or not 1 <= max_actions <= 32: raise ValueError("bounded action count required")
        if type(max_output_tokens) is not int or not 1 <= max_output_tokens <= 65536: raise ValueError("finite output token bound required")
        if type(max_input_bytes) is not int or not 2048 <= max_input_bytes <= 8 << 20: raise ValueError("finite input bound required")
        if type(spec.rate_limit.max_retries) is not int or not 0 <= spec.rate_limit.max_retries <= 5: raise ValueError("finite retry bound required")
        self.max_input_bytes = max_input_bytes
        # WP04: the deployment-declared model window (None = explicitly unknown).
        self.window = window
        self.vision_deployment = vision_deployment
        self._vision_encodings = ()
        self.window_verdicts = []
        # WP17: the OFFLINE cache-marker contract. None = the wire is
        # byte-identical to the pre-WP17 body (apply_cache_markers returns the
        # input unchanged); enabling requires a declared capability and is an
        # owner acceptance decision, never a default.
        self.cache_marker_config = cache_marker_config
        self.openai_prompt_cache = openai_prompt_cache is True and protocol in OPENAI_CACHE_ROUTES
        self.cache_telemetry_enabled = self.openai_prompt_cache
        self.cache_measurement_source = cache_measurement_source or ("provider_reported" if production_wire else "fixture")
        self._cache_prefix_state = None
        self._cache_prefix_report = {}
        self._cache_history_restored = False
        self._last_omissions = ()
        self.spec, self.protocol = spec, protocol
        self.production_wire = production_wire
        self.max_output_bytes, self.max_actions, self.max_output_tokens = max_output_bytes, max_actions, max_output_tokens
        self._transport = transport or CancellableTransport(provider_id=spec.provider_id, max_response_bytes=max_output_bytes)
        self._credential = credential_resolver or credential_for
        self._secrets = ()
        self._defer_text = False
        self.on_presentation = on_presentation
        self.on_activity = on_activity
        self.reasoning_capability = validate_reasoning_capability(reasoning_capability, protocol)
        # G01 slice A: the Host's non-secret deployment declaration, when the factory
        # produced one. The repair surface stays inert until the loop's early gate
        # binds the validated per-run identity; nothing here mints facts on its own.
        self.host_declaration = None if host_declaration is None else HostModelDeclarationV1.model_validate(host_declaration)
        self._repair_identity_digest = None
        # Protocol continuation is deliberately absent from ModelTurnResult/history documents.
        self._continuations = {}
        self._cancelled = threading.Event()
        self._registry = self._manifest = None
        self._runtime_control_ids = tuple(CONTROL_IDS)
        self._history = []
        # Slice B: control result ids a committed successor batch has already
        # named through preceding_control_result_id; those groups follow the
        # ordinary omission rules again.
        self._acknowledged_control = set()
        self.facts = ProviderCallFacts()

    def name(self): return "native-v2:" + self.protocol + ":" + self.spec.provider_id

    def bind_repair_identity(self, model_identity_digest):
        """The loop's early gate binds the validated per-run identity before any request."""
        if self.host_declaration is None or not HEX64_PATTERN.match(str(model_identity_digest or "")):
            raise self._failure("MODEL_REPAIR_IDENTITY_UNBOUND")
        self._repair_identity_digest = model_identity_digest

    def has_private_continuation(self, model_identity_digest, turn_id):
        """The in-memory private capture exists for exactly this (identity, turn) key."""
        capture = self._continuations.get((model_identity_digest, turn_id))
        if self.production_wire and self.protocol == "openai_responses":
            return bool(capture) and all(item.get("encrypted_content") for item in capture
                                         if item.get("type") == "reasoning")
        return bool(capture)

    def _continuation_key(self, turn_id):
        return (self._repair_identity_digest, turn_id)
    def bind_tools(self, registry, manifest, *, runtime_control_ids=None):
        self._registry,self._manifest=registry,manifest
        if runtime_control_ids is not None:
            if any(value not in CONTROL_IDS for value in runtime_control_ids):raise ValueError("unknown trusted runtime control")
            self._runtime_control_ids=tuple(runtime_control_ids)
    def bind_progressive_catalog(self, catalog):
        self._progressive_catalog = catalog

    def catalog_search_result(self, action):
        if action.tool_id != "tool_search":
            raise self._failure("CATALOG_SEARCH_REQUIRED")
        result = self._progressive_catalog.search(**action.arguments)
        return json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

    def catalog_dispatch_action(self, action):
        if action.tool_id != "call_catalog_tool":
            return action
        try:
            entry = self._progressive_catalog.resolve(action.arguments)
        except ValueError as exc:
            raise self._failure(str(exc)) from None
        registry, manifest = self._registry(), self._manifest()
        descriptor = manifest.get(entry.action)
        if entry.action not in registry.declared_ids() or descriptor is None or not descriptor.callable_now:
            raise self._failure("CATALOG_TOOL_UNAVAILABLE")
        registration = registry.get(entry.action)
        if descriptor.effect_class.value != registration.effect_class.value:
            raise self._failure("DESCRIPTOR_REGISTRY_MISMATCH")
        arguments = action.arguments["arguments"]
        if not manifest.validate(entry.action, arguments).ok:
            raise self._failure("CATALOG_ARGUMENTS_REFUSED")
        return ModelAction(action.call_id, entry.action, arguments, arguments_digest(arguments),
                           descriptor_binding(descriptor, registration), "tool")
    def cancel(self):
        self._cancelled.set()
        cancel = getattr(self._transport, "cancel", None)
        if callable(cancel): cancel()
    def reset_cancel(self):
        reset = getattr(self._transport, "reset_cancel", None)
        if callable(reset): reset()
        self._cancelled.clear()
    def _check_cancel(self):
        if self._cancelled.is_set(): raise self._failure("REQUEST_CANCELLED", ProviderFailureKind.STREAM_INTERRUPTED)
    def _failure(self, reason, kind=ProviderFailureKind.MALFORMED_RESPONSE):
        return ProviderFailure(reason, kind=kind, provider_id=self.spec.provider_id)
    def _activity_begin(self):
        self._activity_request = uuid.uuid4().hex
        self._activity_items = {}
        self._public_pending = []
        self._protocol_output = []
        self._attempt_has_content = False
        self._response_failure = None
        # G01 slice A: the request-scoped recognition collector exists only while a
        # Host declaration rides this adapter; it never observes the old path.
        self._collector = None if self.host_declaration is None else _TurnRecognition(
            protocol=self.protocol, contract=self.host_declaration.continuation_contract,
            summary_field=self.reasoning_capability.get("chat_summary_field")
            if self.protocol == "chat_completions" else None)

    def _activity_emit(self, operation, item, text, status="running"):
        if self.on_activity is None:return
        event = dict(operation=operation, requestId=self._activity_request,
            itemId=item["id"], kind=item["kind"], text=text, status=status)
        if item["phase"] is not None:event["phase"] = item["phase"]
        try:self.on_activity(event)
        except Exception:pass  # Observers cannot change execution.

    def _public(self, key, text, *, summary=False, phase=None):
        if not isinstance(text,str) or not text:return
        phase = phase if phase in ("commentary","final_answer") else None
        item = self._activity_items.get(key)
        if item is None:
            kind = "reasoning_summary" if summary else "progress" if phase=="commentary" else "answer" if phase=="final_answer" else "assistant"
            item = dict(id=self._activity_request+":"+str(len(self._activity_items)),kind=kind,phase=phase,text="")
            self._activity_items[key] = item
            self._activity_emit("start",item,"")
        self._public_pending.append((key,text,not summary))
        self._public_drain()

    def _public_drain(self, *, final=False):
        """Redact across global order, each item, and legacy text channel.

        Retain only actual credential-prefix suffixes for every channel, so a
        short safe summary cannot lock all subsequent public text. Check both
        chronological deltas and stable item display order before publishing.
        """
        entries = self._public_pending
        if not entries:return
        if self._vision_encodings and not final:
            return
        raw = "".join(text for _,text,_ in entries)
        if self._vision_encodings and contains_image_echo(raw, self._vision_encodings):
            self._public_pending.clear()
            return
        spans = []; offset = 0
        for key,text,legacy in entries:
            spans.append((key,legacy,offset,text))
            offset += len(text)
        channels = [[(0,raw)]]
        channels.extend([(offset,text) for k,_,offset,text in spans if k==key] for key in dict.fromkeys(k for k,_,_,_ in spans))
        channels.append([(offset,text) for _,legacy,offset,text in spans if legacy])
        display=[]
        for key,item in self._activity_items.items():
            if item["text"]:display.append((None,item["text"]))
            display.extend((offset,text) for k,_,offset,text in spans if k==key)
        channels.append(display)
        masks = []; match_extents = []; cut = len(raw)
        for segments in channels:
            content = "".join(text for _,text in segments)
            keep=0
            for secret in self._secrets:
                for length in range(min(len(content),len(secret)-1),0,-1):
                    if content.endswith(secret[:length]):keep=max(keep,length);break
            if not final and keep and content:
                target=max(0,len(content)-keep);position=0
                for offset,text in segments:
                    if position+len(text)>target:
                        if offset is not None:cut=min(cut,offset+target-position)
                        break
                    position+=len(text)
            for secret in self._secrets:
                start = content.find(secret)
                while start>=0:
                    position=0;matched=[]
                    for offset,text in segments:
                        left=max(start,position);right=min(start+len(secret),position+len(text))
                        if left<right and offset is not None:matched.append((offset+left-position,offset+right-position))
                        position+=len(text)
                    masks.extend(matched)
                    if matched:match_extents.append((min(p[0] for p in matched),max(p[1] for p in matched)))
                    start=content.find(secret,start+len(secret))
        for left,right in sorted(match_extents,reverse=True):
            if not final and left<cut<right:cut=left
        merged=[]
        for left,right in sorted(masks):
            if merged and left<=merged[-1][1]:merged[-1]=(merged[-1][0],max(right,merged[-1][1]))
            else:merged.append((left,right))
        remaining = []; offset = 0
        for key,text,legacy in entries:
            length = max(0,min(len(text),cut-offset))
            parts=[];position=offset;end=offset+length
            for left,right in merged:
                if right<=position:continue
                if left>=end:break
                if position<left:parts.append(raw[position:left])
                if offset<=left:parts.append("[REDACTED]")
                position=min(end,right)
            if position<end:parts.append(raw[position:end])
            safe="".join(parts)
            if safe:
                item=self._activity_items[key];item["text"]+=safe
                self._activity_emit("delta",item,safe)
                if legacy:self._present("text",safe)
            if length<len(text):remaining.append((key,text[length:],legacy))
            offset+=len(text)
        self._public_pending=remaining

    def _activity_finish(self, status):
        self._public_drain(final=True)
        self._flush_presentation()
        for item in self._activity_items.values():
            if not item.get("finished"):
                item["finished"]=True
                self._activity_emit("finish",item,item["text"],status)
    def _present(self, kind, value):
        if kind not in ("text","status") or not isinstance(value,str):return
        if kind=="text" and self._defer_text:
            pending = getattr(self, "_presentation_pending", "") + value
            keep = max((len(secret) - 1 for secret in self._secrets), default=0)
            cut = max(0, len(pending) - keep)
            # Never emit half of a credential crossing the held suffix boundary.
            for secret in self._secrets:
                start = pending.find(secret)
                while start >= 0:
                    if start < cut < start + len(secret):
                        cut = start
                    start = pending.find(secret, start + len(secret))
            self._presentation_pending = pending[cut:]
            value = pending[:cut]
            if not value:return
        value=redact(value,self._secrets)
        if self.on_presentation is not None:
            try: self.on_presentation(kind, value)
            except Exception: pass # Presentation is not an execution authority.

    def _flush_presentation(self):
        if self._defer_text:
            value = redact(getattr(self, "_presentation_pending", ""), self._secrets)
            self._presentation_pending = ""
            self._defer_text = False
            if value:self._present("text", value)
    def _view(self):
        if self._registry is None: raise self._failure("TOOL_SCHEMA_CONFIG_REQUIRED")
        registry, manifest = self._registry(), self._manifest()
        ids = registry.declared_ids()
        if (CONTROL_IDS | CATALOG_ENVELOPE_IDS).intersection(ids):
            raise self._failure("RESERVED_CONTROL_NAME_COLLISION")
        catalog = getattr(self, "_progressive_catalog", None)
        descriptors, bindings, categories = [], {}, {}
        for tool_id in ids:
            if catalog is not None and catalog.hides(tool_id):
                continue
            descriptor = manifest.get(tool_id)
            if descriptor is None: raise self._failure("TRUSTED_DESCRIPTOR_MISSING")
            registration = registry.get(tool_id)
            if descriptor.effect_class.value != registration.effect_class.value: raise self._failure("DESCRIPTOR_REGISTRY_MISMATCH")
            if not descriptor.callable_now: continue
            descriptors.append(deepcopy(descriptor)); bindings[tool_id] = descriptor_binding(descriptor, registration); categories[tool_id] = "tool"
        for descriptor in CONTROL_DESCRIPTORS:
            if descriptor.tool_id not in self._runtime_control_ids:continue
            descriptors.append(descriptor); bindings[descriptor.tool_id] = descriptor_binding(descriptor); categories[descriptor.tool_id] = "runtime_control"
        if catalog is not None and catalog.enabled:
            for descriptor in CATALOG_ENVELOPES:
                descriptors.append(descriptor)
                bindings[descriptor.tool_id] = descriptor_binding(descriptor)
                categories[descriptor.tool_id] = "tool"
        return ToolManifest(descriptors), bindings, categories
    def validate_action(self, action, *, allow_shape_feedback=False):
        manifest, bindings, categories = self._view()
        if bindings.get(action.tool_id) != action.schema_binding or categories.get(action.tool_id) != action.category:
            raise self._failure("DESCRIPTOR_BINDING_CHANGED")
        if arguments_digest(action.arguments) != action.arguments_digest: raise self._failure("ACTION_BODY_CHANGED")
        verdict = manifest.validate(action.tool_id, action.arguments)
        if not verdict.ok:
            # A complete, known-usage proposal with a missing/wrongly typed argument
            # has never reached the Broker. The main loop can report it as such;
            # callers that do not opt in retain strict rejection. No body is repaired here.
            if (allow_shape_feedback and action.category == "tool"
                    and verdict.error in (ToolArgumentError.MISSING_REQUIRED, ToolArgumentError.WRONG_TYPE)):
                return verdict
            raise self._failure("ACTION_SCHEMA_REFUSED:" + verdict.error.value)
        if action.category == "runtime_control":
            for value in action.arguments.values():
                if not isinstance(value, str) or len(value.encode("utf-8")) > 4096: raise self._failure("CONTROL_INPUT_LIMIT")
            if action.tool_id == "request_input" and not action.arguments["question"].strip(): raise self._failure("EMPTY_QUESTION")
        if action.tool_id == "call_catalog_tool":
            self.catalog_dispatch_action(action)
        return verdict
    def _messages(self, context, protected=None, *, entries=None, include_private=True):
        system = "Use the supplied reviewed tool schemas. Runtime controls are exclusive turns. Ordinary public replies are allowed. Only Core decides permission, evidence and completion."
        history = []
        repair_bound = self.host_declaration is not None and self._repair_identity_digest is not None
        if entries is None:
            entries = getattr(self, "_request_history", self._history)
        for kind, value in entries:
            if kind == "assistant":
                result = value
                continuation = self._continuations.get(self._continuation_key(result.turn_id))
                if include_private and result.private_continuation_required and not self.has_private_continuation(
                        self._repair_identity_digest, result.turn_id):
                    raise self._failure("PRIVATE_CONTINUATION_UNAVAILABLE")
                if include_private and repair_bound and self.protocol != "chat_completions":
                    requirement = result.recovery.continuation.requirement if result.recovery is not None else None
                    if requirement == "PRIVATE_REQUIRED":
                        if not continuation:
                            raise self._failure("PRIVATE_CONTINUATION_UNAVAILABLE")
                    elif requirement != "NONE":
                        # UNKNOWN, or a record without recovery metadata: the original
                        # public fallback is never taken on a gated adapter.
                        raise self._failure("MODEL_CONTINUATION_UNKNOWN")
                if (include_private and continuation and self.protocol != "chat_completions"
                        and (protected is None or result.private_continuation_required)):
                    if self.protocol == "anthropic_messages":history.append({"role":"assistant","content":deepcopy(continuation)})
                    else:history.extend(deepcopy(continuation))
                    continue
                if self.protocol == "chat_completions":
                    entry = {"role":"assistant", "content":result.public_text}
                    if result.actions: entry["tool_calls"] = [{"id":a.call_id,"type":"function","function":{"name":a.tool_id,"arguments":json.dumps(a.arguments, sort_keys=protected is not None)}} for a in result.actions]
                    history.append(entry)
                elif self.protocol == "anthropic_messages":
                    content = ([{"type":"text","text":result.public_text}] if result.public_text else []) + [{"type":"tool_use","id":a.call_id,"name":a.tool_id,"input":a.arguments} for a in result.actions]
                    history.append({"role":"assistant","content":content or [{"type":"text","text":" "}]})
                else:
                    if result.public_text: history.append({"role":"assistant","content":result.public_text})
                    history.extend({"type":"function_call","call_id":a.call_id,"name":a.tool_id,"arguments":json.dumps(a.arguments, sort_keys=protected is not None)} for a in result.actions)
            else:
                if kind == "control":
                    # The complete Core answer, byte-exact, in the original call's
                    # result slot; the private assistant capture above is kept.
                    call_id, text = value.call_id, value.canonical
                else:
                    call_id, text = value[:2]
                if self.protocol == "chat_completions": history.append({"role":"tool","tool_call_id":call_id,"content":text})
                elif self.protocol == "anthropic_messages": history.append({"role":"user","content":[{"type":"tool_result","tool_use_id":call_id,"content":text}]})
                else: history.append({"type":"function_call_output","call_id":call_id,"output":text})
        if protected is not None:
            history = [{"role":"user","content":protected}, *history]
        if self.protocol == "chat_completions": return system, [{"role":"system","content":system},*history,{"role":"user","content":context}]
        return system, [*history,{"role":"user","content":context}]
    def record_tool_result(self, action, text, artifact_id="", *, complete_control=None):
        if complete_control is not None:
            self._history.append(("control", self._control_entry(action, text, artifact_id, complete_control)))
            return
        self._history.append(("tool", (action.call_id, _durable_text(text), artifact_id)))

    def _control_entry(self, action, text, artifact_id, complete_control):
        """The one trusted typed entry (DESIGN §6): only the original exclusive
        finish control call of a repair-bound adapter may carry a complete
        control history, with the full canonical result text, no durable clip
        and no artifact pointer. Everything else keeps the ordinary bounds."""
        if self.host_declaration is None or self._repair_identity_digest is None:
            raise self._failure("MODEL_REPAIR_IDENTITY_UNBOUND")
        control = complete_control if isinstance(complete_control, CompleteControlHistoryV1) \
            else CompleteControlHistoryV1.model_validate(complete_control)
        if artifact_id != "":
            raise self._failure("CONTROL_RESULT_ARTIFACT_FORBIDDEN")
        if action.category != "runtime_control" or action.tool_id != "propose_finish" \
                or control.call_id != action.call_id:
            raise self._failure("CONTROL_RESULT_ACTION_MISMATCH")
        canonical = canonical_bytes(control.result).decode("utf-8")
        if text != canonical:
            raise self._failure("CONTROL_RESULT_TEXT_MISMATCH")
        return _ControlResult(control.control_result_id, control.call_id, canonical, control)

    def _restore_control(self, value):
        """Restore validates the typed entry like a committed durable fact."""
        if not isinstance(value, dict):
            raise self._failure("CONTROL_RESULT_ACTION_MISMATCH")
        control = CompleteControlHistoryV1.model_validate(value.get("control"))
        canonical = canonical_bytes(control.result).decode("utf-8")
        if value.get("canonical") != canonical or value.get("call_id") != control.call_id:
            raise self._failure("CONTROL_RESULT_TEXT_MISMATCH")
        return _ControlResult(control.control_result_id, control.call_id, canonical, control)

    def restore_history(self, entries):
        restored = []
        for entry in entries:
            if entry[0] == "control":
                restored.append(("control", self._restore_control(entry[1])))
            else:
                restored.append(entry)
        self._history = restored
        self._cache_history_restored = bool(restored)
        for kind, value in restored:
            if kind == "assistant" and value.recovery is not None \
                    and value.recovery.preceding_control_result_id:
                self._acknowledged_control.add(value.recovery.preceding_control_result_id)
    @staticmethod
    def _group_is_complete(group):
        expected = {action.call_id for action in group[0][1].actions}
        actual = [entry[1].call_id if entry[0] == "control" else entry[1][0]
                  for entry in group[1:] if entry[0] in ("tool", "control")]
        return expected == set(actual) and len(actual) == len(expected)

    @staticmethod
    def _preview_group(group):
        catalog_results = {action.call_id for action in group[0][1].actions if action.tool_id == "tool_search"}
        for kind, value in group:
            if kind == "tool":
                call_id, text = value[:2]
                artifact_id = value[2] if len(value) > 2 else ""
                if call_id in catalog_results:
                    preview = text if len(text.encode("utf-8")) <= 8192 else '{"status":"CATALOG_DETAIL_LIMIT"}'
                else:
                    preview = _wire_preview(text, artifact_id)
                yield kind, (call_id, preview, artifact_id)
            else:
                yield kind, value

    def _cache_history_suffix(self, groups):
        """Retain only a contiguous bounded suffix. An older missing private group cuts the suffix."""
        selected = []
        public_bytes = 0
        for group in reversed(groups[-4:]):
            result = group[0][1]
            continuation = self._continuations.get(self._continuation_key(result.turn_id))
            if selected and not self._group_is_complete(group):
                break
            if selected and self.protocol == "openai_responses":
                requirement = result.recovery.continuation.requirement if result.recovery else None
                if (result.private_continuation_required and not continuation
                        or self.host_declaration is not None and self._repair_identity_digest is not None
                        and requirement != "NONE" and not continuation):
                    break
            # Count the same UTF-8 serialization used on the wire. The public
            # size never includes the private continuation that must travel whole.
            _, preview = self._messages("", "", entries=self._preview_group(group), include_private=False)
            history_start = 2 if self.protocol == "chat_completions" else 1
            size = len(json.dumps(preview[history_start:-1], ensure_ascii=False,
                                  separators=(",", ":")).encode("utf-8"))
            if size + public_bytes > 32768:
                break
            public_bytes += size
            selected.append(group)
        return list(reversed(selected))

    def _record_cache_prefix(self, body, messages, protected, selected, *, trimmed):
        def digest(value):
            return hashlib.sha256(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()

        system = body.get("instructions") if self.protocol == "openai_responses" else messages[0]
        tools = digest(body["tools"])
        anchor = digest(protected)
        layout = digest([1, self.protocol, body["model"], system])
        groups = tuple(group[0][1].turn_id for group in selected)
        prior = self._cache_prefix_state
        reason = None
        if self._cache_history_restored:
            reason = "history_restore"
        elif prior is None:
            reason = "initial"
        else:
            old_layout, old_tools, old_anchor, old_groups = prior
            if old_layout != layout:
                reason = "layout"
            elif old_tools != tools:
                reason = "tools"
            elif old_anchor != anchor:
                reason = "protected_zone"
            elif trimmed or groups[:len(old_groups)] != old_groups:
                reason = "history_trim"
        self._cache_prefix_state = (layout, tools, anchor, groups)
        self._cache_history_restored = False
        self._cache_prefix_report = dict(prefix_sha256=digest([system, body["tools"], messages[:-1]]),
                                         prefix_changed_reason=reason)

    def _request(self, context, manifest, *, protected=None, advisory="", echoes=(), images=()):
        self._vision_encodings = ()
        image_blocks = ()
        image_uri_bytes = image_tokens = 0
        if images:
            from base64 import b64encode

            deployment = self.vision_deployment
            if deployment is None or not deployment.matches(self.spec, self.protocol):
                raise self._failure("PROVIDER_VISION_UNSUPPORTED")
            if self.window is None or self.window.context_window_tokens is None:
                raise self._failure("VISION_WINDOW_UNDECLARED")
            if not 1 <= len(images) <= 8 or sum(len(image.data) for image in images) > 2 << 20:
                raise self._failure("IMAGE_TASK_LIMIT")
            self._vision_encodings = tuple(b64encode(image.data).decode("ascii") for image in images)
            uris = tuple("data:" + image.metadata["mimeType"] + ";base64," + data
                         for image, data in zip(images, self._vision_encodings))
            image_uri_bytes = sum(map(len, uris))
            image_tokens = len(images) * deployment.image_tokens
            if self.protocol == "openai_responses":
                image_blocks = tuple(dict(type="input_image", image_url=uri, detail="low") for uri in uris)
            else:
                image_blocks = tuple(dict(type="image_url", image_url=dict(url=uri, detail="low")) for uri in uris)
        if advisory:
            context += "\n" + advisory

        def place_images(messages):
            if image_blocks:
                text_kind = "input_text" if self.protocol == "openai_responses" else "text"
                messages[-1]["content"] = [dict(type=text_kind, text=messages[-1]["content"]), *image_blocks]

        def window_check(encoded):
            return check_wire_window(len(encoded), self.window, image_uri_bytes=image_uri_bytes, image_tokens=image_tokens)

        # Wire history is compatibility state, never another authority/context store.
        # Keep whole call/result groups. The compiler supplies the bounded semantic history.
        groups = []
        for entry in self._history:
            if entry[0] == "assistant": groups.append([entry])
            elif groups: groups[-1].append(entry)
        selected = groups[-1:]
        if protected is not None:
            selected = self._cache_history_suffix(groups)
        # The newest batch must be complete even when the public history cap excludes it.
        for group in selected or groups[-1:]:
            if not self._group_is_complete(group):
                raise self._failure("UNRESOLVED_TOOL_BATCH")
        # G01 slice B: the newest group that carries a control result the model
        # has not yet acknowledged through a successor batch is non-omittable.
        pending_control = None
        if groups:
            for entry in groups[-1][1:]:
                if entry[0] == "control" and entry[1].control_result_id not in self._acknowledged_control:
                    pending_control = entry[1]
        omissions = []
        dropped = len(groups) - len(selected)
        if dropped:
            omissions.append(dict(kind="wire_history_groups", first=groups[0][0][1].turn_id,
                 last=groups[dropped - 1][0][1].turn_id, count=dropped))
        if protected is not None and not selected and groups:
            if pending_control is not None:
                raise self._failure("CONTROL_RESULT_INPUT_LIMIT")
            if groups[-1][0][1].private_continuation_required:
                raise self._failure("PRIVATE_CONTINUATION_INPUT_LIMIT")
        self._request_history = []
        for group in selected:
            self._request_history.extend(self._preview_group(group))
        system, messages = self._messages(context, protected)
        place_images(messages)
        schemas = manifest.model_schema()
        if protected is not None:
            schemas = deepcopy(schemas)
        for schema in schemas: schema["parameters"]["additionalProperties"] = False
        body = {"model":self.spec.model,"stream":self.spec.streaming}
        if self.protocol == "chat_completions":
            body.update(messages=messages,max_completion_tokens=self.max_output_tokens,tools=[{"type":"function","function":dict(s,strict=False)} for s in schemas])
            if self.spec.streaming: body["stream_options"]={"include_usage":True}
            if "reasoning_effort" in self.reasoning_capability:
                body["reasoning_effort"] = self.reasoning_capability["reasoning_effort"]
            path = "/chat/completions"
        elif self.protocol == "anthropic_messages":
            body.update(system=system,messages=messages,max_tokens=self.max_output_tokens,
                tools=[{"name":s["name"],"description":s["description"],"input_schema":s["parameters"]} for s in schemas])
            path = "/messages"
        else:
            if protected is not None:
                body.update(instructions=system, tools=[dict(type="function",strict=False,**s) for s in schemas],
                            input=messages, max_output_tokens=self.max_output_tokens)
            else:
                body.update(instructions=system,input=messages,max_output_tokens=self.max_output_tokens,
                    tools=[dict(type="function",strict=False,**s) for s in schemas])
            body["store"] = False
            if self.production_wire:
                body["include"] = ["reasoning.encrypted_content"]
            reasoning = {}
            for option, key in (("summary", "responses_summary"), ("effort", "reasoning_effort")):
                if key in self.reasoning_capability:
                    reasoning[option] = self.reasoning_capability[key]
            if reasoning:
                body["reasoning"] = reasoning
            path = "/responses"
        # WP17: markers go in after the body is fully assembled, so what the
        # window check and the request hash see IS what the provider receives.
        base = self.spec.base_url.rstrip("/")
        if not urlsplit(base).path: base += "/v1"
        endpoint = base + path
        if protected is not None:
            try:
                body["tools"] = canonical_openai_tools(body["tools"], self.protocol)
            except ValueError as exc:
                raise self._failure("CACHE_TOOL_SCHEMA_INVALID") from exc
        config = self.cache_marker_config
        if protected is None and self.protocol in OPENAI_CACHE_ROUTES:
            config = None
        body = apply_cache_markers(body, self.protocol, config, endpoint=endpoint)
        # G01 slice A: the complete wire construction and its size/window judgment
        # are pure and run BEFORE any credential fetch (DESIGN §2/§4). A wire that
        # cannot be admitted never spends the credential resolver or the reserve.
        encoded = json.dumps(body,ensure_ascii=False,separators=(",",":")).encode("utf-8")
        if protected is not None:
            # Trim only complete oldest groups. Keep a pending control/private newest group whole.
            while selected and (len(encoded) > self.max_input_bytes or
                    (self.window is not None and not window_check(encoded).admitted)):
                if len(selected) == 1 and (pending_control is not None or selected[-1][0][1].private_continuation_required):
                    break
                group, *selected = selected
                self._request_history = self._request_history[len(group):]
                dropped += 1
                omissions.append(dict(kind="wire_history_trim", count=1,
                    artifact_ids=[v[2] for k, v in group if k == "tool" and len(v) > 2 and v[2]]))
                omitted = "\nWIRE_HISTORY_OMITTED (material, not authority); artifacts=" + json.dumps(
                    [pointer for row in omissions for pointer in row.get("artifact_ids", ())])
                system, messages = self._messages(context + omitted, protected)
                place_images(messages)
                body["messages" if self.protocol == "chat_completions" else "input"] = messages
                encoded = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if len(encoded) > self.max_input_bytes and pending_control is not None:
                raise self._failure("CONTROL_RESULT_INPUT_LIMIT")
            if len(encoded) > self.max_input_bytes and selected and selected[-1][0][1].private_continuation_required:
                raise self._failure("PRIVATE_CONTINUATION_INPUT_LIMIT")
        elif len(encoded) > self.max_input_bytes and self._request_history:
            if pending_control is not None:
                # The latest control group is never dropped, clipped or enlarged
                # into a budget (DESIGN §6): the known Core answer either rides
                # the original input bound whole or the run stops before any
                # credential, reserve or HTTP.
                raise self._failure("CONTROL_RESULT_INPUT_LIMIT")
            if selected and selected[-1][0][1].private_continuation_required:
                raise self._failure("PRIVATE_CONTINUATION_INPUT_LIMIT")
            # Drop the complete group, never an isolated tool result. Preserve source pointers.
            pointers = [v[2] for k,v in self._request_history if k=="tool" and len(v)>2 and v[2]]
            self._request_history = []
            omitted = "\nWIRE_HISTORY_OMITTED (material, not authority); artifacts="+json.dumps(pointers)
            system, messages = self._messages(context+omitted)
            place_images(messages)
            if self.protocol=="chat_completions":body["messages"]=messages
            elif self.protocol=="anthropic_messages":body["messages"]=messages
            else:body["input"]=messages
            omissions.append(dict(kind="wire_history_latest_group", count=1, artifact_ids=pointers))
            encoded = json.dumps(body,ensure_ascii=False,separators=(",",":")).encode("utf-8")
        if len(encoded) > self.max_input_bytes:raise self._failure("INPUT_LIMIT_PROTECTED_CONTEXT_RETAINED")
        # WP04: the window check runs on the COMPLETE wire, before HTTP. A
        # declared window that cannot hold the request plus the output reserve
        # is refused here -- never by trimming constraints to fit.
        if self.window is not None:
            verdict=window_check(encoded)
            self.window_verdicts.append(verdict)
            if not verdict.admitted:
                if pending_control is not None:
                    raise self._failure("CONTROL_RESULT_WINDOW_LIMIT:estimated=%d+reserve=%d>window=%d"%(
                        verdict.estimated_input_tokens,verdict.output_reserve_tokens,verdict.context_window_tokens))
                raise self._failure("MODEL_WINDOW_EXCEEDED:estimated=%d+reserve=%d>window=%d"%(verdict.estimated_input_tokens,verdict.output_reserve_tokens,verdict.context_window_tokens))
        if images:
            self._check_vision_budget(verdict.total_estimated_tokens)
        if omissions:self._present("status","wire_history_omitted")
        secret = self._credential(self.spec)
        if secret and advisory and (secret in advisory or any(secret in value for value in echoes)):
            raise self._failure("ADVISORY_SECRET_REFUSED")
        self._advisory_echoes = echoes
        self._secrets = tuple(dict.fromkeys(((secret,) if secret else ()) + echoes))
        if secret and len(secret) > 4096:raise self._failure("CREDENTIAL_LENGTH_UNSUPPORTED")
        self._presentation_pending = ""
        self._defer_text = bool(self._secrets and self.spec.streaming)
        headers = {"Content-Type":"application/json", "Accept":"text/event-stream" if self.spec.streaming else "application/json"}
        if self.protocol == "anthropic_messages":
            headers["anthropic-version"]="2023-06-01"
            if secret: headers["x-api-key"]=secret
        elif secret: headers["Authorization"]="Bearer " + secret
        self._history = list(self._request_history)
        self._last_omissions = tuple(omissions)
        if protected is not None:
            self._record_cache_prefix(body, messages, protected, selected, trimmed=bool(dropped))
        self.facts.request_body_hashes.append(hashlib.sha256(encoded).hexdigest())
        return HttpRequest(url=endpoint,headers=headers,body=encoded)
    def _check_vision_budget(self, estimated_tokens):
        transport = self._transport
        if not isinstance(transport, BudgetedTransport) or transport.bounds.tokens < estimated_tokens:
            raise self._failure("VISION_DISPATCH_BUDGET_LIMIT")
        try:
            view = transport.core.budget_view()
            if (view["halted"] or any(
                    cap < quantity + view["occupied"].get(key, 0)
                    for key, quantity in transport.bounds.model_dump().items()
                    for cap in (view["budget"][key],))):
                raise self._failure("VISION_TASK_BUDGET_LIMIT")
        except (AttributeError, KeyError, TypeError, ValueError):
            raise self._failure("VISION_TASK_BUDGET_UNAVAILABLE") from None

    def _usage(self, raw):
        if not isinstance(raw, dict): return ModelUsage(source=self.protocol+":missing")
        first = "prompt_tokens" if self.protocol == "chat_completions" else "input_tokens"
        second = "completion_tokens" if self.protocol == "chat_completions" else "output_tokens"
        inputs, outputs = measured(raw.get(first)), measured(raw.get(second))
        if self.protocol=="anthropic_messages" and inputs is not None:
            for key in ("cache_creation_input_tokens","cache_read_input_tokens"):
                if key in raw:
                    value=measured(raw[key]);inputs=inputs+value if value is not None and inputs is not None else None
        total=measured(raw.get("total_tokens")) if self.protocol!="anthropic_messages" else None
        computed=inputs+outputs if inputs is not None and outputs is not None else None
        if self.production_wire and self.protocol != "anthropic_messages":
            if computed is None or total != computed:
                total = None
        elif total is None:
            total = computed
        elif computed is not None and total != computed:
            total = None
        details=raw.get("prompt_tokens_details" if self.protocol=="chat_completions" else "input_tokens_details")
        cached=measured(details.get("cached_tokens")) if isinstance(details,dict) else None
        if self.protocol=="anthropic_messages":cached=measured(raw.get("cache_read_input_tokens"))
        output_details = raw.get("completion_tokens_details" if self.protocol == "chat_completions"
                                 else "output_tokens_details")
        reasoning = measured(output_details.get("reasoning_tokens")) if isinstance(output_details, dict) else None
        if cached is not None and (inputs is None or cached > inputs):
            cached = None
        if reasoning is not None and (outputs is None or reasoning > outputs):
            reasoning = None
        return ModelUsage(inputs, outputs, total, cached, source=self.protocol+":reported",
                          reasoning_tokens=reasoning)
    def _plain(self, data):
        if self.production_wire and self.protocol == "openai_responses":
            return self._responses_document(data)
        if self._collector is not None and self.protocol == "chat_completions":
            self._collector.observe_plain(data)
        if not isinstance(data,dict):raise ValueError("response must be an object")
        calls, texts = [], []
        if self.protocol == "chat_completions":
            choices = data.get("choices")
            if not isinstance(choices,list) or len(choices)!=1: raise self._failure("SINGLE_CHOICE_REQUIRED")
            choice = choices[0]; message = choice.get("message")
            if not isinstance(message,dict): raise self._failure("MESSAGE_REQUIRED")
            field = self.reasoning_capability.get("chat_summary_field")
            if field:self._public(("summary",0),message.get(field),summary=True)
            text = message.get("content")
            if isinstance(text,str): texts.append(text)
            elif isinstance(text,list): texts.extend(p["text"] for p in text if isinstance(p,dict) and p.get("type") in ("text","output_text") and isinstance(p.get("text"),str))
            self._public(("text",0),"".join(texts))
            reason = "refusal" if message.get("refusal") else choice.get("finish_reason")
            if self.production_wire and reason not in ("stop", "tool_calls", "function_call"):
                if reason not in ("refusal", "length", "content_filter"):
                    raise self._failure("INVALID_CHAT_TERMINAL")
                return "".join(texts), [], False, reason, self._usage(data.get("usage"))
            for call in message.get("tool_calls") or []:
                if self.production_wire and call.get("type") != "function":
                    raise self._failure("FUNCTION_REQUIRED")
                function = call.get("function")
                if not isinstance(function,dict): raise self._failure("FUNCTION_REQUIRED")
                calls.append((call.get("id"), function.get("name"), strict_json(function.get("arguments",""))))
            reason = choice.get("finish_reason")
            if message.get("refusal"):reason="refusal"
            complete = reason in (("tool_calls","function_call") if calls else ("stop",))
            if self.production_wire and not complete:
                raise self._failure("CHAT_TERMINAL_MISMATCH")
        elif self.protocol == "anthropic_messages":
            self._protocol_output = deepcopy(data.get("content") or [])
            for index,item in enumerate(data.get("content") or []):
                if item.get("type")=="text" and isinstance(item.get("text"),str):
                    texts.append(item["text"]);self._public(("text",index),item["text"])
                elif item.get("type")=="thinking":self._public(("summary",index),item.get("thinking"),summary=True)
                elif item.get("type")=="tool_use": calls.append((item.get("id"),item.get("name"),item.get("input")))
            reason = data.get("stop_reason")
            complete = reason in (("tool_use",) if calls else ("end_turn","stop_sequence"))
        else:
            self._protocol_output = deepcopy(data.get("output") or [])
            for index,item in enumerate(data.get("output") or []):
                if item.get("type")=="function_call": calls.append((item.get("call_id"),item.get("name"),strict_json(item.get("arguments",""))))
                elif item.get("type")=="reasoning":
                    for n,part in enumerate(item.get("summary") or []):
                        if part.get("type")=="summary_text":self._public(("summary",index,n),part.get("text"),summary=True)
                elif item.get("type")=="message":
                    for n,part in enumerate(item.get("content",[])):
                        if part.get("type")=="output_text" and isinstance(part.get("text"),str):
                            texts.append(part["text"]);self._public(("text",index,n),part["text"],phase=item.get("phase"))
            reason = data.get("status")
            complete = reason=="completed"
        return "".join(texts), calls, complete, str(reason or "MISSING_TERMINAL"), self._usage(data.get("usage"))
    def _responses_document(self, data, *, emit=None):
        """Validate the terminal snapshot before it can describe a tool batch."""
        if not isinstance(data, dict) or data.get("object", "response") != "response":
            raise self._failure("RESPONSE_OBJECT_REQUIRED")
        status = data.get("status")
        if status not in ("completed", "incomplete", "failed"):
            raise self._failure("INVALID_RESPONSE_TERMINAL")
        if (data.get("error") is not None and status != "failed"
                or data.get("incomplete_details") is not None and status != "incomplete"):
            raise self._failure("RESPONSE_TERMINAL_MISMATCH")
        output = self._response_output(data)
        texts, calls = [], []
        refused = False
        reasoning_missing = False
        for index, item in enumerate(output):
            kind = item["type"]
            if status == "completed" and item.get("status") not in (None, "completed"):
                raise self._failure("INCOMPLETE_RESPONSE_ITEM")
            if kind == "function_call":
                self._attempt_has_content = True
                # Incomplete terminals can contain a partial JSON argument string.
                if status == "completed":
                    calls.append((item["call_id"], item["name"], strict_json(item["arguments"])))
            elif kind == "reasoning":
                self._attempt_has_content = True
                reasoning_missing |= not bool(item.get("encrypted_content"))
                if "responses_summary" in self.reasoning_capability:
                    for number, part in enumerate(item["summary"]):
                        self._public(("summary", index, number), part["text"], summary=True)
            else:
                for number, part in enumerate(item["content"]):
                    if part["type"] == "refusal":
                        self._attempt_has_content = True
                        refused = True
                    else:
                        text = part["text"]
                        self._attempt_has_content |= bool(text)
                        texts.append(text)
                        if emit is None:
                            self._public(("text", index, number), text, phase=item.get("phase"))
                        else:
                            emit(index, number, text, item.get("phase"))
        self._protocol_output = output
        reason = status
        if status == "incomplete":
            details = data.get("incomplete_details")
            wire_reason = details.get("reason") if isinstance(details, dict) else None
            reason = wire_reason if wire_reason in ("max_output_tokens", "content_filter") else "UNKNOWN_INCOMPLETE_REASON"
        elif status == "failed":
            error = data.get("error")
            code = error.get("code") if isinstance(error, dict) else None
            self._response_failure = self._wire_failure(code=code)
        elif refused:
            reason = "refusal"
        elif calls and reasoning_missing:
            reason = "PRIVATE_CONTINUATION_UNAVAILABLE"
        complete = reason == "completed"
        return "".join(texts), calls if complete else [], complete, reason, self._usage(data.get("usage"))

    def _response_item(self, item):
        if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"]:
            raise self._failure("RESPONSE_ITEM_ID_REQUIRED")
        kind = item.get("type")
        if kind == "function_call":
            if not all(isinstance(item.get(key), str) and item[key] for key in ("call_id", "name")):
                raise self._failure("INVALID_FUNCTION_IDENTITY")
            if not isinstance(item.get("arguments"), str):
                raise self._failure("INVALID_FUNCTION_ARGUMENTS")
            return (item["id"], kind, item["call_id"], item["name"], item["arguments"])
        if kind == "reasoning":
            encrypted = item.get("encrypted_content")
            summary = item.get("summary")
            if encrypted is not None and not isinstance(encrypted, str):
                raise self._failure("INVALID_ENCRYPTED_REASONING")
            if not isinstance(summary, list) or any(
                not isinstance(part, dict) or part.get("type") != "summary_text"
                or not isinstance(part.get("text"), str) for part in summary
            ):
                raise self._failure("INVALID_REASONING_SUMMARY")
            return (item["id"], kind, encrypted, tuple(part["text"] for part in summary))
        if kind != "message" or item.get("role") != "assistant" or not isinstance(item.get("content"), list):
            raise self._failure("UNSUPPORTED_RESPONSE_ITEM")
        parts = tuple(self._response_part(part) for part in item["content"])
        return (item["id"], kind, item.get("phase"), parts)

    def _response_part(self, part):
        fields = {"output_text": "text", "refusal": "refusal"}
        kind = part.get("type") if isinstance(part, dict) else None
        field = fields.get(kind) if isinstance(kind, str) else None
        if field is None or not isinstance(part.get(field), str):
            raise self._failure("UNSUPPORTED_RESPONSE_CONTENT")
        return kind, part[field]

    def _response_output(self, document):
        output = document.get("output") if isinstance(document, dict) else None
        if not isinstance(output, list) or len(output) > 256:
            raise self._failure("RESPONSE_OUTPUT_REQUIRED")
        ids, calls = set(), set()
        for item in output:
            self._response_item(item)
            if item["id"] in ids:
                raise self._failure("DUPLICATE_RESPONSE_ITEM")
            ids.add(item["id"])
            if item["type"] == "function_call":
                if item["call_id"] in calls:
                    raise self._failure("INVALID_CALL_ID")
                calls.add(item["call_id"])
        return output

    def _response_frames(self, response):
        event, chunks = "", []
        size = count = 0
        for raw in response.lines:
            self._check_cancel()
            size += len(raw)
            if size > self.max_output_bytes:
                raise self._failure("OUTPUT_LIMIT", ProviderFailureKind.STREAM_INTERRUPTED)
            line = raw.decode("utf-8", errors="strict").rstrip("\r\n")
            if not line:
                if chunks:
                    count += 1
                    if count > 10000:
                        raise self._failure("EVENT_LIMIT")
                    yield event, "\n".join(chunks)
                event, chunks = "", []
            elif line.startswith("data:"):
                chunks.append(line[5:].removeprefix(" "))
            elif line.startswith("event:"):
                event = line[6:].strip()
        if chunks:
            raise self._failure("INCOMPLETE_SSE_FRAME", ProviderFailureKind.STREAM_INTERRUPTED)

    def _responses_stream(self, response):
        assembly = _ResponsesAssembly(self)
        terminal = None
        for event, raw in self._response_frames(response):
            if terminal is not None:
                raise self._failure("EVENT_AFTER_TERMINAL")
            value = strict_json(raw)
            if not isinstance(value, dict):
                raise self._failure("EVENT_OBJECT_REQUIRED")
            kind = value.get("type")
            if not isinstance(kind, str) or (event and event != kind):
                raise self._failure("EVENT_TYPE_MISMATCH")
            if self._collector is not None:
                self._collector.observe_stream_frame(raw, event)
            if kind == "error":
                raise self._wire_failure(code=value.get("code")) or self._failure("RESPONSE_STREAM_ERROR")
            if kind in _ResponsesAssembly.TERMINALS:
                terminal = assembly.complete(kind, value.get("response"))
            else:
                assembly.observe(kind, value)
        if terminal is None:
            raise self._failure("MISSING_TERMINAL", ProviderFailureKind.STREAM_INTERRUPTED)
        return self._responses_document(terminal, emit=assembly.emit_remaining_text)

    def _wire_failure(self, *, code=None, status=None, headers=None):
        if status in (401, 403):
            kind = ProviderFailureKind.AUTHENTICATION_FAILED
        elif code == "insufficient_quota":
            kind = ProviderFailureKind.QUOTA_EXHAUSTED
        elif code == "context_length_exceeded":
            kind = ProviderFailureKind.CONTEXT_LENGTH_EXCEEDED
        elif status == 404 or code in ("model_not_found", "model_not_available"):
            kind = ProviderFailureKind.MODEL_UNAVAILABLE
        elif status == 429 or (status is None and code == "rate_limit_exceeded"):
            kind = ProviderFailureKind.RATE_LIMITED
        elif (status is not None and 500 <= status <= 599) or (status is None and code == "server_error"):
            kind = ProviderFailureKind.SERVER_ERROR
        elif status is not None:
            kind = ProviderFailureKind.MALFORMED_RESPONSE
        else:
            return None
        raw_delay = next((value for key, value in (headers or {}).items() if key.lower() == "retry-after"), None)
        return ProviderFailure(
            f"HTTP_{status}" if status is not None else kind.value,
            kind=kind, provider_id=self.spec.provider_id, status_code=status,
            retry_after_s=_parse_retry_after(raw_delay),
        )

    def _http_failure(self, response):
        # Only the finite allowlist in _wire_failure can escape this adapter.
        code = None
        body = getattr(response, "error_body", None)
        if body is None:
            body = getattr(response, "body", b"")
        if 0 < len(body) <= 8192:
            try:
                document = strict_json(body.decode("utf-8"))
                error = document.get("error") if isinstance(document, dict) else None
                code = error.get("code") if isinstance(error, dict) else None
            except (ValueError, RecursionError):
                pass
        return self._wire_failure(code=code, status=response.status, headers=response.headers)

    def _stream(self, response):
        if self.production_wire and self.protocol == "openai_responses":
            return self._responses_stream(response)
        slots, texts, usage, reason = {}, [], {}, None
        protocol_items = {}
        terminal = False; size = 0; buffer = []; event_type = ""; count = 0
        def handle(data):
            nonlocal terminal, reason, count
            count += 1
            if count > 10000: raise self._failure("EVENT_LIMIT")
            if self._collector is not None:
                self._collector.observe_stream_frame(data, event_type)
            if self.production_wire and terminal:
                raise self._failure("EVENT_AFTER_TERMINAL")
            if data == "[DONE]":
                if self.protocol != "chat_completions": raise self._failure("WRONG_TERMINAL")
                terminal = True; return
            value = strict_json(data)
            if not isinstance(value,dict): raise self._failure("EVENT_OBJECT_REQUIRED")
            if self.protocol == "chat_completions":
                choices = value.get("choices", [])
                reported_usage = value.get("usage")
                if isinstance(reported_usage, dict):
                    if self.production_wire and (choices or reason is None or usage):
                        raise self._failure("INVALID_CHAT_USAGE_CHUNK")
                    usage.update(reported_usage)
                for choice in choices:
                    if choice.get("index",0)!=0: raise self._failure("SINGLE_CHOICE_REQUIRED")
                    delta = choice.get("delta") or {}
                    if self.production_wire and reason is not None and reason != "refusal":
                        raise self._failure("EVENT_AFTER_CHAT_FINISH")
                    if choice.get("finish_reason") is not None and reason != "refusal":
                        reason = choice["finish_reason"]
                    if self.production_wire and delta.get("refusal"):
                        self._attempt_has_content = True
                        reason = "refusal"
                    if any(delta.get(key) for key in ("content", "tool_calls", "reasoning_content", "reasoning")):
                        self._attempt_has_content = True
                    field = self.reasoning_capability.get("chat_summary_field")
                    if field:self._public(("summary",0),delta.get(field),summary=True)
                    if isinstance(delta.get("content"),str): texts.append(delta["content"]); self._public(("text",0),delta["content"])
                    for call in delta.get("tool_calls") or []:
                        index = call.get("index")
                        if type(index) is not int or not 0<=index<self.max_actions: raise self._failure("INVALID_CALL_INDEX")
                        slot = slots.setdefault(index,{"id":None,"name":None,"parts":[],"done":False})
                        if call.get("id") is not None:
                            if slot["id"] is not None and slot["id"]!=call["id"]: raise self._failure("CALL_ID_CHANGED")
                            slot["id"]=call["id"]
                        function = call.get("function") or {}
                        if function.get("name") is not None:
                            if slot["name"] is not None and slot["name"]!=function["name"]: raise self._failure("CALL_NAME_CHANGED")
                            slot["name"]=function["name"]
                        if isinstance(function.get("arguments"),str): slot["parts"].append(function["arguments"])
            else:
                kind = value.get("type",event_type)
                index = value.get("index",value.get("output_index",0))
                if type(index) is not int or not 0<=index<256: raise self._failure("INVALID_ITEM_INDEX")
                if self.protocol == "anthropic_messages":
                    if kind == "message_start": usage.update((value.get("message") or {}).get("usage") or {})
                    elif kind == "content_block_start":
                        block = value.get("content_block") or {}
                        if index in slots: raise self._failure("DUPLICATE_BLOCK")
                        protocol_items[index]=deepcopy(block)
                        slots[index]={"type":block.get("type"),"id":block.get("id"),"name":block.get("name"),"seed":block.get("input",{}),"parts":[],"done":False}
                        if block.get("type")=="text" and isinstance(block.get("text"),str):
                            texts.append(block["text"]);self._public(("text",index),block["text"])
                        elif block.get("type")=="thinking":self._public(("summary",index),block.get("thinking"),summary=True)
                    elif kind == "content_block_delta":
                        delta = value.get("delta") or {}
                        if delta.get("type") in ("text_delta","thinking_delta","signature_delta"):
                            if index not in protocol_items:raise self._failure("UNSTARTED_PUBLIC_BLOCK")
                            field={"text_delta":"text","thinking_delta":"thinking","signature_delta":"signature"}[delta["type"]]
                            expected={"text":"text","thinking":"thinking","signature":"thinking"}[field]
                            if protocol_items[index].get("type")!=expected:raise self._failure("BLOCK_DELTA_TYPE_MISMATCH")
                            fragment=delta.get(field,"")
                            if not isinstance(fragment,str):raise self._failure("INVALID_BLOCK_DELTA")
                            protocol_items[index][field]=protocol_items[index].get(field,"")+fragment
                            if field=="text":texts.append(fragment);self._public(("text",index),fragment)
                            elif field=="thinking":self._public(("summary",index),fragment,summary=True)
                        elif delta.get("type")=="input_json_delta":
                            if index not in slots or slots[index]["type"]!="tool_use": raise self._failure("UNSTARTED_TOOL_BLOCK")
                            slots[index]["parts"].append(delta.get("partial_json", ""))
                    elif kind == "content_block_stop":
                        if index not in slots: raise self._failure("UNSTARTED_BLOCK_STOP")
                        slots[index]["done"]=True
                        if slots[index].get("type")=="tool_use" and slots[index]["parts"]:
                            protocol_items[index]["input"]=strict_json("".join(slots[index]["parts"]))
                    elif kind == "message_delta": reason=(value.get("delta") or {}).get("stop_reason"); usage.update(value.get("usage") or {})
                    elif kind == "message_stop": terminal=True
                    elif kind == "error": raise self._failure("STREAM_ERROR")
                else:
                    if kind == "response.output_item.added":
                        item=value.get("item") or {}
                        protocol_items[index]=deepcopy(item)
                        if item.get("type")=="function_call": slots[index]={"id":item.get("call_id"),"name":item.get("name"),"parts":[item.get("arguments","")],"done":False}
                    elif kind == "response.function_call_arguments.delta":
                        if index not in slots: raise self._failure("UNSTARTED_ARGUMENTS")
                        slots[index]["parts"].append(value.get("delta", ""))
                    elif kind == "response.function_call_arguments.done":
                        if index not in slots: raise self._failure("UNSTARTED_ARGUMENTS_DONE")
                        slot=slots[index]; final=value.get("arguments")
                        if isinstance(final,str):
                            current="".join(slot["parts"])
                            if current and current!=final: raise self._failure("ARGUMENTS_CHANGED")
                            slot["parts"]=[final]
                        protocol_items[index]["arguments"]="".join(slot["parts"])
                        slot["done"]=True
                    elif kind == "response.output_item.done":
                        item=value.get("item") or {}
                        if item:protocol_items[index]=deepcopy(item)
                    elif kind in ("response.reasoning_summary_text.delta","response.reasoning_summary_text.done"):
                        n=value.get("summary_index",0)
                        if type(n) is not int or not 0<=n<256:raise self._failure("INVALID_SUMMARY_INDEX")
                        item=protocol_items.setdefault(index,{"type":"reasoning","summary":[]})
                        summaries=item.setdefault("summary",[])
                        while len(summaries)<=n:summaries.append({"type":"summary_text","text":""})
                        fragment=value.get("delta","")
                        if kind.endswith(".done"):
                            final=value.get("text","");current=summaries[n]["text"]
                            if not isinstance(final,str) or not final.startswith(current):raise self._failure("SUMMARY_CHANGED")
                            fragment=final[len(current):]
                        summaries[n]["text"]+=fragment
                        self._public(("summary",index,n),fragment,summary=True)
                    elif kind == "response.output_text.delta":
                        fragment=value.get("delta", "");texts.append(fragment)
                        n=value.get("content_index",0)
                        if type(n) is not int or not 0<=n<256:raise self._failure("INVALID_CONTENT_INDEX")
                        item=protocol_items.setdefault(index,{"type":"message","role":"assistant","content":[]})
                        content=item.setdefault("content",[])
                        while len(content)<=n:content.append({"type":"output_text","text":""})
                        content[n]["text"]+=fragment
                        self._public(("text",index,value.get("content_index",0)),fragment,phase=item.get("phase"))
                    elif kind in ("response.completed","response.incomplete","response.failed"):
                        document=value.get("response") or {};reason=document.get("status") or kind.split(".")[1];usage.update(document.get("usage") or {});terminal=True
                        if isinstance(document.get("output"),list):
                            protocol_items.clear();protocol_items.update(enumerate(deepcopy(document["output"])))
        for line in response.lines:
            self._check_cancel(); size += len(line)
            if size > self.max_output_bytes: raise self._failure("OUTPUT_LIMIT",ProviderFailureKind.STREAM_INTERRUPTED)
            text=line.decode("utf-8",errors="strict").rstrip("\r\n")
            if self._collector is not None:
                self._collector.observe_stream_line(text)
            if not text:
                if buffer: handle("\n".join(buffer));buffer=[]
                event_type=""
            elif text.startswith("data:"): buffer.append(text[5:].lstrip(" "))
            elif text.startswith("event:"): event_type=text[6:].strip()
        if buffer: handle("\n".join(buffer))
        if self.production_wire and (not terminal or reason is None):
            raise self._failure("MISSING_TERMINAL", ProviderFailureKind.STREAM_INTERRUPTED)
        calls=[]
        if self.production_wire and reason not in ("tool_calls", "function_call", "stop"):
            return "".join(texts), calls, False, str(reason), self._usage(usage)
        self._protocol_output=[protocol_items[k] for k in sorted(protocol_items)]
        for index,slot in sorted(slots.items()):
            if self.protocol=="anthropic_messages" and slot.get("type")!="tool_use":continue
            if self.protocol!="chat_completions" and not slot["done"]: return "".join(texts),[],False,"UNFINISHED_ARGUMENTS",self._usage(usage)
            arguments = strict_json("".join(slot["parts"])) if slot["parts"] else slot.get("seed",{})
            calls.append((slot["id"],slot["name"],arguments))
        success_reason = (("tool_calls","function_call") if calls else ("stop",)) if self.protocol=="chat_completions" else (("tool_use",) if calls else ("end_turn","stop_sequence")) if self.protocol=="anthropic_messages" else ("completed",)
        if self.production_wire and reason not in success_reason:
            raise self._failure("CHAT_TERMINAL_MISMATCH")
        return "".join(texts),calls,terminal and reason in success_reason,str(reason or "MISSING_TERMINAL"),self._usage(usage)
    def next_turn(self, turn_input):
        self._vision_encodings = ()
        self._activity_begin()
        try:
            result=self._next_turn(turn_input)
            complete=result.termination in (TurnTermination.ACTIONS,TurnTermination.RESPONSE_ENDED)
        except BaseException as exc:
            status="interrupted" if self._cancelled.is_set() or isinstance(exc,ProviderFailure) and exc.kind is ProviderFailureKind.STREAM_INTERRUPTED else "failed"
            self._activity_finish(status)
            self._vision_encodings = ()
            raise
        self._activity_finish("completed" if complete else "failed" if result.reason=="failed" else "interrupted")
        self._vision_encodings = ()
        if complete:self._present("status","response_complete")
        return result

    def _attach_recovery(self, result):
        """Bind the collector-produced fact to the result (DESIGN §5.4).

        An adapter whose identity was never bound by the loop's early gate mints
        no recovery metadata at all, so the old path stays byte-identical.
        """
        if self._repair_identity_digest is None:
            self._collector = None
            return result
        fact=self._collector.finalize(actions=result.actions,
            complete=result.termination in (TurnTermination.ACTIONS,TurnTermination.RESPONSE_ENDED),
            capture=self._protocol_output)
        if fact.requirement=="PRIVATE_REQUIRED" and not self._continuations.get(self._continuation_key(result.turn_id)):
            # next_turn must not return a required-private fact without the capture.
            raise self._failure("PRIVATE_CONTINUATION_UNAVAILABLE")
        recovery=ModelTurnRecoveryV1(model_identity_digest=self._repair_identity_digest,
            original_protocol=self.protocol,continuation=fact,
            preceding_control_result_id=self._selected_control_lineage())
        lineage=recovery.preceding_control_result_id
        if lineage is not None:
            # A successor batch built on the selected input acknowledges that
            # control group; the old group follows the ordinary omission rules
            # again from the next request on (DESIGN §6).
            self._acknowledged_control.add(lineage)
        return dataclass_replace(result,recovery=recovery)

    def _selected_control_lineage(self):
        """The control result id actually present in the selected request input.

        Only the newest wire group is sent, so the lineage names exactly the
        input this turn was built on; None when the input carried no pending
        control result.
        """
        lineage = None
        for kind, value in getattr(self, "_request_history", ()):
            if kind == "control":
                lineage = value.control_result_id
        return lineage

    def _safe_continuation(self, result):
        output=deepcopy(self._protocol_output)
        actions={action.call_id:action for action in result.actions}
        fields=[];texts=[];summaries=[]
        for item in output:
            kind=item.get("type")
            if kind=="message":
                for part in item.get("content") or []:
                    for field in ("text","refusal"):
                        if isinstance(part.get(field),str):fields.append((part,field));texts.append((part,field))
            elif kind=="reasoning":
                for part in item.get("summary") or []:
                    if isinstance(part.get("text"),str):fields.append((part,"text"));summaries.append((part,"text"))
            elif kind=="text" and isinstance(item.get("text"),str):fields.append((item,"text"));texts.append((item,"text"))
            elif kind in ("function_call","tool_use"):
                call_id=item.get("call_id") if kind=="function_call" else item.get("id")
                action=actions.get(call_id)
                if action is None:raise self._failure("UNVALIDATED_PROTOCOL_ACTION")
                if kind=="function_call":item["arguments"]=json.dumps(action.arguments)
                else:item["input"]=deepcopy(action.arguments)
            # Signed thinking/redacted-thinking and encrypted_content remain
            # byte-exact private protocol state; public reasoning uses _public.
        for channel in (fields,texts,summaries):_redact_joined_fields(channel,self._secrets)
        if self.production_wire and self.protocol == "openai_responses":
            # Rebuild only the Responses input item fields the next request needs.
            output = [self._response_input_item(item) for item in output]
        return output

    @staticmethod
    def _response_input_item(item):
        kind = item["type"]
        if kind == "function_call":
            return {key: item[key] for key in ("type", "call_id", "name", "arguments")}
        if kind == "reasoning":
            return {key: item[key] for key in ("type", "id", "summary", "encrypted_content") if key in item}
        parts = []
        for part in item["content"]:
            if part["type"] == "output_text":
                parts.append({"type": "output_text", "text": part["text"], "annotations": []})
            else:
                parts.append({"type": "refusal", "refusal": part["refusal"]})
        message = {"type": "message", "id": item["id"], "role": "assistant",
                   "status": "completed", "content": parts}
        if item.get("phase") in ("commentary", "final_answer"):
            message["phase"] = item["phase"]
        return message

    def _finish_usage(self, response, usage):
        finish = getattr(self._transport, "finish_request", None)
        overrun = callable(finish) and finish(response, usage=NormalizedModelUsage(usage.total_tokens, usage.source)) is True
        self.facts.last_usage = UsageTelemetry(
            input_tokens=usage.input_tokens, output_tokens=usage.output_tokens,
            total_tokens=usage.total_tokens, cached_input_tokens=usage.cached_input_tokens,
            reasoning_tokens=usage.reasoning_tokens,
        )
        if usage.total_tokens is not None:
            self.facts.record_usage(self.facts.last_usage)
        return overrun

    def _send_attempt(self, request, *, on_dispatch=None):
        budgeted = isinstance(self._transport, BudgetedTransport)
        if budgeted:
            before = self._transport.dispatch_count
            previous_callback = self._transport.on_provider_dispatch
            self._transport.on_provider_dispatch = on_dispatch
        else:
            reserve_active_window_gate(provider_id=self.spec.provider_id, action_class="model_request")
            self.facts.requests += 1
        try:
            if not budgeted and on_dispatch is not None:
                on_dispatch()
            if self.spec.streaming:
                return self._transport.stream(request, timeout_s=self.spec.request_timeout_s)
            return self._transport.send(request, timeout_s=self.spec.request_timeout_s)
        finally:
            if budgeted:
                self._transport.on_provider_dispatch = previous_callback
                self.facts.requests += self._transport.dispatch_count - before

    def _next_turn(self, turn_input):
        # G01 slice A: the adapter entry re-checks the same Host declaration and the
        # original protocol against its own current facts, before any request work.
        if self.host_declaration is not None:
            problem = declaration_spec_mismatch(self.host_declaration, protocol=self.protocol,
                provider_id=self.spec.provider_id, model=self.spec.model, base_url=self.spec.base_url,
                streaming=self.spec.streaming, reasoning_capability=self.reasoning_capability)
            if problem is not None:
                raise self._failure(problem)
        manifest, bindings, categories = self._view()
        advisory = getattr(turn_input, "advisory_data", "")
        images = getattr(turn_input, "images", ())
        echoes = ()
        if advisory:
            originals = (*getattr(turn_input, "advisory_echoes", ()), "UNTRUSTED_ADVISORY_DATA")
            echoes = tuple(dict.fromkeys(
                form for value in originals if len(value) >= 4
                for form in (value, json.dumps(value, ensure_ascii=True)[1:-1])
            ))
        if self.openai_prompt_cache:
            protected, tail = turn_input.context.prompt_cache_parts()
            request = self._request(tail, manifest, protected=protected, advisory=advisory, echoes=echoes, images=images)
        else:
            request = self._request(turn_input.context.text, manifest, advisory=advisory, echoes=echoes, images=images)
        self._present("status","request_started")
        maximum = min(2, self.spec.rate_limit.max_retries) if self.production_wire else self.spec.rate_limit.max_retries
        for retry in range(maximum + 1):
            self._check_cancel()
            if retry:
                self._activity_begin()
            self._attempt_has_content = False
            self._response_failure = None
            self.facts.last_usage = UsageTelemetry()
            self.facts.last_status_code = None
            response = None
            sample = None
            measured_usage = None

            def on_dispatch():
                nonlocal sample
                sample = self.facts.cache_attempt(measurement_source=self.cache_measurement_source,
                    local_eligibility="BYPASS_CONTRACT_INCOMPATIBLE",
                    provider_requests=1,
                    core_model_requests=int(isinstance(self._transport, BudgetedTransport)),
                    **self._cache_prefix_report)

            try:
                response = self._send_attempt(request, on_dispatch=on_dispatch if self.facts.cache_event_sink else None)
                self.facts.last_status_code = response.status
                if response.status != 200:
                    raise self._http_failure(response)
                if self.spec.streaming:
                    text, calls, complete, reason, usage = self._stream(response)
                else:
                    if len(response.body) > self.max_output_bytes:
                        raise self._failure("OUTPUT_LIMIT")
                    text, calls, complete, reason, usage = self._plain(strict_json(response.body.decode("utf-8")))
                if images:
                    unsafe = lambda value: contains_image_echo(value, self._vision_encodings)
                    if unsafe(text):
                        text = "[IMAGE_ECHO_REDACTED]"
                    if isinstance(reason, str) and unsafe(reason):
                        reason = "image_echo_redacted"
                    structured = json.dumps([calls, self._protocol_output], ensure_ascii=False)
                    if (unsafe(structured) or any(item.get("type") in ("input_image", "image_url", "output_image")
                                                  for item in self._protocol_output)):
                        self._public_pending.clear()
                        self._protocol_output = []
                        self._finish_usage(response, usage)
                        raise self._failure("IMAGE_ECHO_REFUSED")
                text = redact(text, self._secrets)
                if echoes and isinstance(reason, str):
                    reason = redact(reason, echoes)
                self._check_cancel()
                if not self.production_wire:
                    # Preserve accounting of old synthetic/compatibility fixtures.
                    self._finish_usage(response, usage)

                actions = self._validate_calls(calls, bindings, categories, manifest, usage) if complete else []
                self._check_cancel()
                if self.production_wire and self._finish_usage(response, usage):
                    return self._incomplete_result(text, "BUDGET_OVERRUN", usage)
                self._check_cancel()
                if self._response_failure is not None:
                    raise self._response_failure
                if not complete:
                    return self._incomplete_result(text, reason, usage)
                measured_usage = self.facts.last_usage

                private_required = bool(self.production_wire and self.protocol == "openai_responses" and
                                        any(item.get("type") == "reasoning" for item in self._protocol_output))
                result = ModelTurnResult(uuid.uuid4().hex, self.protocol,
                    TurnTermination.ACTIONS if actions else TurnTermination.RESPONSE_ENDED, text, tuple(actions),
                    usage, omissions=self._last_omissions, private_continuation_required=private_required)
                if self._protocol_output:
                    self._continuations = {self._continuation_key(result.turn_id): self._safe_continuation(result)}
                if self._collector is not None:
                    result = self._attach_recovery(result)
                self._history.append(("assistant", result))
                return result
            except (ValueError, TypeError, KeyError, UnicodeError, RecursionError, AttributeError, IndexError) as exc:
                self._fail_attempt()
                raise self._failure("MALFORMED_WIRE:" + type(exc).__name__) from None
            except ProviderFailure as exc:
                overrun = self._fail_attempt()
                self.facts.record_failure(exc.kind)
                if overrun or not exc.retryable or retry == maximum or self._cancelled.is_set():
                    raise
                if self.production_wire and (
                    self._attempt_has_content
                    or (exc.status_code is not None and 400 <= exc.status_code < 500 and exc.status_code != 429)
                    or exc.kind not in (ProviderFailureKind.RATE_LIMITED,
                        ProviderFailureKind.SERVER_ERROR, ProviderFailureKind.TIMEOUT)
                ):
                    raise
                delay = exc.retry_after_s
                if delay is None and response is not None:
                    raw_delay = next((v for k, v in response.headers.items() if k.lower() == "retry-after"), None)
                    delay = _parse_retry_after(raw_delay)
                ceiling = min(15, self.spec.rate_limit.max_retry_after_s) if self.production_wire else self.spec.rate_limit.max_retry_after_s
                if self.production_wire and delay is not None and delay > ceiling:
                    raise
                if delay is None and self.production_wire:
                    delay = .5 * 2 ** retry
                self.facts.retries += 1
                if self._cancelled.wait(min(ceiling, delay or 0)):
                    self._check_cancel()
            finally:
                self.facts.end_cache_attempt(sample, measured_usage)
                if response is not None and self.spec.streaming:
                    close = getattr(response.lines, "close", None)
                    if callable(close):
                        close()

    def _fail_attempt(self):
        fail = getattr(self._transport, "fail_current_request", None)
        return callable(fail) and fail() is True

    def _incomplete_result(self, text, reason, usage):
        result = ModelTurnResult(uuid.uuid4().hex, self.protocol,
            classify_incomplete_termination(self.protocol, reason), public_text=text, usage=usage,
            reason=reason, omissions=self._last_omissions)
        return self._attach_recovery(result) if self._collector is not None else result

    def _validate_calls(self, calls, bindings, categories, manifest, usage):
        if len(calls) > self.max_actions:
            raise self._failure("ACTION_LIMIT")
        actions, seen = [], set()
        for call_id, name, args in calls:
            if not isinstance(call_id, str) or not call_id or len(call_id) > 128 or call_id in seen:
                raise self._failure("INVALID_CALL_ID")
            seen.add(call_id)
            encoded_args = json.dumps(args, ensure_ascii=False)
            if any(value in call_id or value in encoded_args for value in getattr(self, "_advisory_echoes", ())):
                raise self._failure("ADVISORY_ECHO_IN_ACTION")
            if any(secret in encoded_args for secret in self._secrets):
                raise self._failure("CREDENTIAL_ECHO_IN_ACTION")
            if name not in bindings or not isinstance(args, dict):
                raise self._failure("UNDECLARED_OR_INVALID_ACTION")
            if len(json.dumps(args).encode()) > 65536:
                raise self._failure("ARGUMENT_LIMIT")
            validation = manifest.validate(name, args)
            shape_feedback = (usage.total_tokens is not None and categories[name] == "tool"
                and validation.error in (ToolArgumentError.MISSING_REQUIRED, ToolArgumentError.WRONG_TYPE))
            if not validation.ok and not shape_feedback:
                raise self._failure("ACTION_SCHEMA_REFUSED")
            action = ModelAction(call_id, name, args, arguments_digest(args), bindings[name], categories[name])
            self.validate_action(action, allow_shape_feedback=shape_feedback)
            actions.append(action)
        if any(action.category == "runtime_control" for action in actions) and len(actions) != 1:
            raise self._failure("CONTROL_REQUIRES_EXCLUSIVE_TURN")
        return actions

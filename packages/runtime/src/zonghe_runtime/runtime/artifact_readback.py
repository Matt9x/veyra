"""WP02 (OPT03/OPT04): the model-facing artifact readback contract.

Three facts this module owns, so the contract cannot drift between them:

1. **The wire preview is head/tail, never prefix-only.** The Core tool layer
   (UPG9.3) already spends its display budget keeping head AND tail, with the
   recovery pointer in the middle marker. A wire layer that clips to the first
   N chars destroys exactly the tail diagnostics and the pointer. The
   re-clip here recognizes the Core marker, preserves it intact, and always
   names the Runtime artifact so a paginated readback can recover the rest.

2. **The readback is a typed, run-scoped, pure read.** One function, one
   payload shape: SUCCESS with a page, or REFUSED with a closed refusal
   reason. Cross-task artifact ids, the private ``mcp-raw:`` namespace, and
   out-of-range pages are refused without leaking existence. No host path is
   ever part of the payload -- the artifact id is the only handle.

3. **The tool is inert until the deployment enables it.** The descriptor
   ships ``configured=False``, so ``callable_now`` is False and the tool is
   not even shown to the model (discovery is not enablement). Turning it on
   is the Core-authorization decision recorded for WP15, not a default.
"""

from __future__ import annotations

import json
from typing import Any

from .artifacts import ArtifactStore
from .tool_contracts import ArgumentSpec, ToolDescriptor, ToolEffectClass, Visibility

ARTIFACT_READBACK_TOOL_ID = "read_artifact"

# The Core tool layer's head/tail marker (tools.py _limit_output, UPG9.3).
CORE_TRUNCATION_MARKER = "...[truncated: showing head/tail; kept "

#: Hard bound shared with ArtifactStore.read: one page, never "the whole thing".
MAX_PAGE_BYTES = 65536


def artifact_readback_descriptor(*, enabled: bool = False) -> ToolDescriptor:
    """The single trusted declaration for the model-facing readback tool.

    ``enabled=False`` (the default) keeps the tool out of the wire entirely:
    ``configured=False`` makes ``callable_now`` False, and the manifest builder
    only offers callable tools. Deployment code that accepts the
    Core-authorization decision passes ``enabled=True``.
    """
    return ToolDescriptor(
        tool_id=ARTIFACT_READBACK_TOOL_ID,
        schema_version=1,
        effect_class=ToolEffectClass.PURE_READ,
        arguments=(
            ArgumentSpec("artifact_id", "string", True,
                "The artifact id exactly as it appeared in a truncation marker of THIS run."),
            ArgumentSpec("offset", "integer", True,
                "Byte offset of the page to read; start at 0, continue at next_offset."),
            ArgumentSpec("limit", "integer", False,
                "Original-byte page size 1..1024 (default 1024). UTF-8 is readable text with byte offsets; binary is explicitly base64. Oversized final pages are refused."),
        ),
        capabilities=("artifact_readback",),
        timeout_s=5,
        max_output_bytes=MAX_PAGE_BYTES,
        # §6.3 discovery is not enablement: an unenabled readback is HIDDEN, so
        # it is structurally absent from the wire, not merely refused at call time.
        visibility=Visibility.VISIBLE if enabled else Visibility.HIDDEN,
        source="runtime_artifact_owner",
        configured=enabled,
        unavailable_reason="" if enabled else "artifact readback is not enabled for this deployment",
    )


def read_artifact_page(
    store: ArtifactStore,
    *,
    run_id: str,
    artifact_id: str,
    offset: int,
    limit: int = MAX_PAGE_BYTES,
) -> dict[str, Any]:
    """One typed readback page, or one typed refusal. Never raises to the model.

    Run scoping: the model may only name artifacts of ITS OWN run
    (``artifact:{run_id}:...``). A foreign id is refused WITHOUT an existence
    leak -- the same refusal shape as an unknown id. The private ``mcp-raw:``
    namespace is refused the same way (the private reader keeps its rule:
    metadata may be enumerated, bodies are not served here).
    """
    if type(artifact_id) is not str or not artifact_id:
        return _refused("INVALID_REQUEST")
    if artifact_id.startswith("mcp-raw:"):
        return _refused("PRIVATE_RAW_REFUSED")
    prefix = "artifact:" + str(run_id) + ":"
    if not artifact_id.startswith(prefix):
        # Same shape as UNKNOWN_ARTIFACT: no existence leak across tasks.
        return _refused("UNKNOWN_ARTIFACT")
    if type(offset) is not int or type(limit) is not int:
        return _refused("INVALID_REQUEST")
    chunk, refusal = store.read(artifact_id=artifact_id, offset=offset, limit=limit)
    if refusal is not None or chunk is None:
        reason = refusal.value if refusal is not None else "UNKNOWN_ARTIFACT"
        return _refused(reason)
    return {
        "status": "OK",
        "artifact_id": chunk.artifact_id,
        "offset": chunk.offset,
        "content": chunk.content,
        "total_bytes": chunk.total_bytes,
        "more": chunk.more,
        "next_offset": chunk.next_offset,
        # Honest incompleteness: a partial capture is marked as partial on
        # every page, so the model never mistakes a clipped capture for the
        # whole output.
        "partial_capture": chunk.partial,
    }


def _refused(reason: str) -> dict[str, Any]:
    return {"status": "REFUSED", "not_started": True, "reason": reason, "content": ""}


def format_page_for_wire(page: dict[str, Any]) -> str:
    """The deterministic JSON payload the model receives as the tool result."""
    return json.dumps(page, sort_keys=True, ensure_ascii=False)


def append_readback_pointers(preview: str, sources: tuple[dict, ...], *, enabled: bool = False) -> str:
    """Keep source handles separate from the bounded presentation preview."""
    if not sources:
        return preview
    suffix = ("[READBACK_AVAILABLE_REQUIRES_CORE_AUTH; use read_artifact with offset=0 and limit<=1024]"
        if enabled else "[READBACK_DISABLED; original capture saved; no model readback tool is enabled]")
    return str(preview) + "\n[OUTPUT_READBACK_SOURCES " + json.dumps(
        list(sources), sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "]\n" + suffix


PUBLIC_READBACK_PAGE_BYTES = 1024


def _public_fragment(body: bytes, offset: int, limit: int):
    """Mirror Core's byte/hash projection; Core independently verifies the delivered page."""
    import base64
    try:
        body.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        fragment = body[offset:offset + limit]
        return fragment, dict(encoding="base64",
            content_base64=base64.b64encode(fragment).decode("ascii"))
    body[:offset].decode("utf-8", errors="strict")
    end = min(offset + limit, len(body))
    while end > offset:
        try:
            fragment = body[offset:end]
            text = fragment.decode("utf-8", errors="strict")
            return fragment, dict(encoding="utf-8", content=text)
        except UnicodeDecodeError:
            end -= 1
    if offset < len(body):
        raise ValueError("ARTIFACT_PAGE_LIMIT_TOO_SMALL")
    return b"", dict(encoding="utf-8", content="")


class ArtifactReadbackAdapter:
    """Byte pages behind the ordinary Broker/Core authorization and settlement.

    This adapter grants no permission. Core admits the registered public source
    before invoke and independently checks the exact page digest at settlement.
    """
    def __init__(self, store: ArtifactStore):
        from pathlib import Path
        from .raw_artifacts import TypedRawArtifactStorage
        if getattr(store, "_root", None) is None:
            raise ValueError("ARTIFACT_READBACK_PERSISTENCE_REQUIRED")
        self.store = store
        self.raw = TypedRawArtifactStorage(root=Path(store._root) / "raw")
        self.invocations = []

    def invoke(self, invocation):
        import base64
        import hashlib
        from .raw_artifacts import RawArtifactRefused
        from .tools import ToolOutcome
        self.invocations.append(invocation.attempt_id)
        try:
            args = invocation.args
            if (type(args) is not dict or not {"artifact_id", "offset"} <= set(args)
                    or set(args) - {"artifact_id", "offset", "limit"}):
                raise ValueError("ARTIFACT_PAGE_INVALID")
            identifier, offset, limit = args["artifact_id"], args["offset"], args.get("limit", PUBLIC_READBACK_PAGE_BYTES)
            if (type(identifier) is not str or not identifier or len(identifier) > 512
                    or identifier.startswith(("mcp-raw:", "preview-file:", "review-file:"))
                    or type(offset) is not int or offset < 0
                    or type(limit) is not int or not 1 <= limit <= PUBLIC_READBACK_PAGE_BYTES):
                raise ValueError("ARTIFACT_PAGE_INVALID")
            try:
                pointer, body = self.raw._load(identifier)
                stream, complete, sha = pointer.stream, pointer.capture_complete, pointer.sha256
            except RawArtifactRefused as exc:
                if exc.code != "UNKNOWN_ARTIFACT":
                    raise
                artifact = self.store.get(identifier)
                if artifact is None or not artifact.readable:
                    raise ValueError("ARTIFACT_NOT_READABLE")
                body = artifact.content.encode("utf-8")
                stream = artifact.stream
                complete = not artifact.partial and artifact.total_bytes == len(body) and not artifact.missing_reason
                sha = hashlib.sha256(body).hexdigest()
            if offset > len(body):
                raise ValueError("ARTIFACT_PAGE_RANGE")
            fragment, projection = _public_fragment(body, offset, limit)
            page = dict(status="OK", artifact_id=identifier, stream=stream,
                offset=offset, next_offset=offset + len(fragment),
                more=offset + len(fragment) < len(body), captured_bytes=len(body),
                total_bytes=len(body) if complete else None, capture_complete=complete,
                sha256=sha, page_sha256=hashlib.sha256(fragment).hexdigest(), **projection)
            payload = format_page_for_wire(page)
            if len(payload) > 2048:
                raise ValueError("ARTIFACT_PAGE_WIRE_LIMIT")
            encoded = payload.encode("utf-8")
            return ToolOutcome(invocation.attempt_id, payload, hashlib.sha256(encoded).hexdigest(),
                effect_receipt="native_readback:" + invocation.attempt_id, capture_complete=True,
                output_bytes=len(encoded), output_digest=hashlib.sha256(encoded).hexdigest())
        except (ValueError, OSError, RawArtifactRefused):
            payload = format_page_for_wire(_refused("ARTIFACT_READ_UNAVAILABLE"))
            return ToolOutcome(invocation.attempt_id, payload, hashlib.sha256(payload.encode()).hexdigest(),
                failed=True, capture_complete=False, output_bytes=len(payload.encode()),
                output_digest=hashlib.sha256(payload.encode()).hexdigest())

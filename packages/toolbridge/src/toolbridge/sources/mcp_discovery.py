"""MCP stdio metadata discovery (TB-M4-004).

One-shot, stdio-only discovery under the frozen protocol profile
``2025-06-18 handshake-era stdio discovery``: spawn the operator-configured
server, run ``initialize`` → ``notifications/initialized`` → ``tools/list``, map
the discovered tools to ``ToolDescriptor`` records, then terminate and reap the
server.

Framing follows the published MCP stdio transport contract: JSON-RPC 2.0
messages delimited by newlines, UTF-8, never containing embedded newlines. This
is the standard framing, not a ToolBridge-invented protocol. Only the
``2025-06-18`` handshake era is supported; any other negotiated version fails
closed. A newer revision would require its own frozen decision.

Explicitly out of scope: ``tools/call``, resources, prompts, sampling, roots,
HTTP, SSE, sessions, reconnects, and any long-lived server management.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from collections.abc import Mapping
from contextlib import suppress
from typing import Any, NamedTuple

from pydantic import Field, field_validator

from toolbridge.domain.errors import ErrorCode
from toolbridge.domain.models import (
    Availability,
    AvailabilityReason,
    AvailabilityStatus,
    BindingOrigin,
    CapabilityBinding,
    DESCRIPTION_MAX_CHARS,
    FrozenDomainModel,
    ProbeResult,
    Provenance,
    RawFormat,
    SourceType,
    ToolDescriptor,
    ToolSource,
)
from toolbridge.domain.provenance import build_raw_evidence
from toolbridge.domain.toolid import build_tool_id
from toolbridge.normalization import InputCategory, normalize_schema
from toolbridge.probes._process import (
    DRAIN_CHUNK_BYTES,
    POLL_INTERVAL_SECONDS,
    SanitizedCapture,
    join_captures,
    peek_stream,
    sanitize_capture,
    spawn_bounded,
    start_capture,
    stop_captures,
    terminate_and_reap,
)
from toolbridge.probes.redact import redact_text
from toolbridge.probes.spec import (
    MCP_HANDSHAKE_PROBE_ID,
    ProbeSpec,
    build_child_env,
    forwarded_values,
    mcp_probe_spec,
    neutral_cwd,
)
from toolbridge.version import PACKAGE_VERSION

#: The frozen v0.1 MCP protocol profile. Only this handshake era is supported.
MCP_PROTOCOL_PROFILE = "2025-06-18 handshake-era stdio discovery"

#: The protocol version ToolBridge advertises and requires back. A server that
#: negotiates anything else fails closed; no alternate semantics are implemented.
MCP_PROTOCOL_VERSION = "2025-06-18"

MCP_CLIENT_NAME = "veritas-toolbridge"

#: Bounded protocol frame size. Exceeding it fails the handshake closed.
MCP_MAX_MESSAGE_BYTES = 4 * 1024 * 1024

#: D18: max tools per source.
MCP_MAX_TOOLS_PER_SOURCE = 1024

#: The only capability an MCP-discovered tool receives.
MCP_TOOL_CAPABILITY = "mcp.tool_invoke"

_INITIALIZE_REQUEST_ID = 1
_TOOLS_LIST_REQUEST_ID = 2
_MAX_UNRELATED_MESSAGES = 64

#: Diagnostics that make a discovery run partial (never silently swallowed).
_DEGRADING_CODES = frozenset(
    {
        ErrorCode.BOUND_EXCEEDED,
        ErrorCode.DUPLICATE_ID,
        ErrorCode.NAME_INVALID,
        ErrorCode.PARSE_FAILED,
        ErrorCode.SCHEMA_INVALID,
    }
)


class _ProtocolError(Exception):
    """Internal, fixed-message protocol failure. Never carries server text."""

    def __init__(self, code: ErrorCode, reason: AvailabilityReason, detail: str):
        self.code = code
        self.reason = reason
        self.detail = detail
        super().__init__(detail)


class _ToolsCapabilityAbsent(Exception):
    """The server initialized but does not advertise the tools capability.

    Per the protocol, ``tools/list`` must not be issued in that case. This is a
    degraded (not failed) discovery: the handshake itself succeeded.
    """


class _MetadataKeyCollision(Exception):
    """Redaction collapsed two distinct inbound mapping keys into one.

    The entry cannot be represented faithfully, so it is dropped with explicit
    evidence rather than silently overwriting one of the two values.
    """


class McpServerSpec(FrozenDomainModel):
    """An operator-configured MCP server plus its bounded probe policy.

    The embedded :class:`ProbeSpec` is pinned to ``mcp/handshake`` so this type
    can never be repurposed as a generic command launcher, and the working
    directory is not configurable (v0.1 always uses the neutral directory).
    """

    source_id: str = Field(min_length=1)
    probe: ProbeSpec

    @field_validator("probe")
    @classmethod
    def _require_handshake_probe(cls, value: ProbeSpec) -> ProbeSpec:
        if value.probe_id != MCP_HANDSHAKE_PROBE_ID:
            raise ValueError(
                "CONFIG_INVALID: an MCP server spec requires the mcp/handshake probe"
            )
        return value


def mcp_server_spec(
    source_id: str,
    argv: object,
    *,
    timeout_seconds: float | None = None,
    env_names: tuple[str, ...] | None = None,
) -> McpServerSpec:
    """Build an MCP server spec under the frozen bounded probe policy."""

    return McpServerSpec(
        source_id=source_id,
        probe=mcp_probe_spec(
            argv,
            timeout_seconds=timeout_seconds,
            env_names=env_names,
        ),
    )


class McpDiscoveryResult(FrozenDomainModel):
    """M4-local discovery result, sized for hand-off to M5.

    Not a registry and not a snapshot: M5 composes
    sources/probes → CapabilityRegistry → snapshot.
    """

    source_id: str = Field(min_length=1)
    descriptors: tuple[ToolDescriptor, ...] = ()
    probe_result: ProbeResult
    diagnostics: tuple[ErrorCode, ...] = ()
    server_name: str | None = None
    server_version: str | None = None
    protocol_version: str | None = None
    reported_tool_count: int = Field(default=0, ge=0)
    next_cursor_present: bool = False
    secret_guard: bool = False
    server_terminated: bool = False
    #: True when the server advertised the tools capability.
    tools_capability_advertised: bool = True
    #: True when inbound tool metadata had to be redacted before domain entry.
    metadata_redacted: bool = False
    #: The redaction pattern classes that matched inbound metadata.
    metadata_pattern_classes: tuple[str, ...] = ()
    #: Tool entries dropped because redaction collapsed two distinct mapping
    #: keys into one; the entry could not be represented faithfully.
    metadata_key_collisions: int = Field(default=0, ge=0)
    #: Redaction-scanned server stderr; local diagnostic only.
    stderr: SanitizedCapture | None = None

    @field_validator("metadata_pattern_classes", mode="before")
    @classmethod
    def _canonical_metadata_classes(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            raise TypeError("metadata_pattern_classes must be a collection")
        return tuple(sorted(set(value)))

    @field_validator("diagnostics", mode="before")
    @classmethod
    def _canonical_diagnostics(cls, value: object) -> tuple[ErrorCode, ...]:
        if value is None:
            return ()
        if isinstance(value, str):  # ErrorCode is a str subclass too
            raise TypeError("diagnostics must be a collection of error codes")
        codes = {ErrorCode(item) for item in value}
        return tuple(sorted(codes, key=lambda code: code.value))


class _Handshake(NamedTuple):
    tools: tuple[Any, ...]
    server_name: str | None
    server_version: str | None
    protocol_version: str | None
    next_cursor_present: bool


class _StdioReader:
    """Deadline-bounded, non-blocking newline-delimited frame reader.

    Every read is preceded by a non-destructive availability probe, so the
    handshake can never leave a thread blocked on a pipe whose write end is held
    open by a surviving wrapper or grandchild.
    """

    def __init__(self, stream: Any):
        self._fd = stream.fileno()
        self._buffer = bytearray()

    def read_message(self, deadline: float) -> dict[str, Any]:
        while True:
            newline = self._buffer.find(b"\n")
            if newline >= 0:
                line = bytes(self._buffer[:newline])
                del self._buffer[: newline + 1]
                return self._decode(line)

            state, available = peek_stream(self._fd)
            if state == "eof":
                raise _ProtocolError(
                    ErrorCode.PROBE_FAILED,
                    AvailabilityReason.PROBE_FAILED,
                    "the server closed the stdio stream",
                )
            if state == "idle":
                if time.monotonic() >= deadline:
                    raise _ProtocolError(
                        ErrorCode.PROBE_TIMEOUT,
                        AvailabilityReason.PROBE_TIMEOUT,
                        "the handshake exceeded the probe timeout",
                    )
                time.sleep(POLL_INTERVAL_SECONDS)
                continue

            want = (
                DRAIN_CHUNK_BYTES if available <= 0 else min(available, DRAIN_CHUNK_BYTES)
            )
            try:
                chunk = os.read(self._fd, want)
            except BlockingIOError:
                continue
            except (OSError, ValueError) as exc:
                raise _ProtocolError(
                    ErrorCode.PROBE_FAILED,
                    AvailabilityReason.PROBE_FAILED,
                    "the stdio channel failed",
                ) from exc
            if not chunk:
                raise _ProtocolError(
                    ErrorCode.PROBE_FAILED,
                    AvailabilityReason.PROBE_FAILED,
                    "the server closed the stdio stream",
                )

            self._buffer += chunk
            if len(self._buffer) > MCP_MAX_MESSAGE_BYTES:
                raise _ProtocolError(
                    ErrorCode.BOUND_EXCEEDED,
                    AvailabilityReason.PROBE_FAILED,
                    "the server sent a frame larger than the frozen bound",
                )

    @staticmethod
    def _decode(line: bytes) -> dict[str, Any]:
        if len(line) > MCP_MAX_MESSAGE_BYTES:
            raise _ProtocolError(
                ErrorCode.BOUND_EXCEEDED,
                AvailabilityReason.PROBE_FAILED,
                "the server sent a frame larger than the frozen bound",
            )
        try:
            # MCP frames MUST be UTF-8; a non-UTF-8 frame is a protocol
            # violation, not evidence, so decoding is strict here (probe
            # captures use replacement instead).
            payload = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise _ProtocolError(
                ErrorCode.PARSE_FAILED,
                AvailabilityReason.PROBE_FAILED,
                "the server sent a frame that is not valid UTF-8 JSON",
            ) from exc
        if not isinstance(payload, dict):
            raise _ProtocolError(
                ErrorCode.PARSE_FAILED,
                AvailabilityReason.PROBE_FAILED,
                "the server sent a frame that is not a JSON object",
            )
        return payload


# --- stdio framing ---------------------------------------------------------


def _write_message(proc: Any, payload: Mapping[str, Any]) -> None:
    """Write one newline-delimited UTF-8 JSON-RPC message."""

    frame = (
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        + "\n"
    ).encode("utf-8")
    proc.stdin.write(frame)
    proc.stdin.flush()


def _require_result(payload: Mapping[str, Any]) -> dict[str, Any]:
    if payload.get("jsonrpc") != "2.0":
        raise _ProtocolError(
            ErrorCode.PARSE_FAILED,
            AvailabilityReason.PROBE_FAILED,
            "the server did not answer with JSON-RPC 2.0",
        )
    if "error" in payload:
        # Deliberately fixed text: server-provided error text is untrusted and
        # must never reach an error message or an evidence model.
        raise _ProtocolError(
            ErrorCode.PROBE_FAILED,
            AvailabilityReason.PROBE_FAILED,
            "the server returned a JSON-RPC error response",
        )
    result = payload.get("result")
    if not isinstance(result, dict):
        raise _ProtocolError(
            ErrorCode.PARSE_FAILED,
            AvailabilityReason.PROBE_FAILED,
            "the response did not contain a result object",
        )
    return result


def _await_response(reader: _StdioReader, expected_id: int, deadline: float) -> dict[str, Any]:
    """Read until the response matching ``expected_id`` arrives.

    Unrelated server notifications are skipped, bounded so a chatty server
    cannot make the handshake loop forever.
    """

    for _ in range(_MAX_UNRELATED_MESSAGES):
        payload = reader.read_message(deadline)
        if payload.get("id") == expected_id:
            return payload
    raise _ProtocolError(
        ErrorCode.PARSE_FAILED,
        AvailabilityReason.PROBE_FAILED,
        "no response matched the request id",
    )


def _server_identity(result: Mapping[str, Any]) -> tuple[str | None, str | None]:
    info = result.get("serverInfo")
    if not isinstance(info, Mapping):
        return None, None
    name = info.get("name")
    version = info.get("version")
    return (
        name if isinstance(name, str) and name else None,
        version if isinstance(version, str) and version else None,
    )


def _validate_negotiation(init_result: Mapping[str, Any]) -> None:
    """Validate version and server capability before any further request.

    v0.1 implements exactly one protocol profile, so a different negotiated
    version is unsupported and fails closed rather than being reinterpreted.
    """

    negotiated = init_result.get("protocolVersion")
    if not isinstance(negotiated, str) or negotiated != MCP_PROTOCOL_VERSION:
        raise _ProtocolError(
            ErrorCode.PARSE_FAILED,
            AvailabilityReason.PROBE_FAILED,
            f"the server negotiated an unsupported MCP protocol version; "
            f"ToolBridge v0.1 supports only {MCP_PROTOCOL_VERSION}",
        )

    capabilities = init_result.get("capabilities")
    if not isinstance(capabilities, Mapping):
        raise _ProtocolError(
            ErrorCode.PARSE_FAILED,
            AvailabilityReason.PROBE_FAILED,
            "the initialize result did not contain a capabilities object",
        )

    tools_capability = capabilities.get("tools")
    if tools_capability is None:
        raise _ToolsCapabilityAbsent
    if not isinstance(tools_capability, Mapping):
        raise _ProtocolError(
            ErrorCode.PARSE_FAILED,
            AvailabilityReason.PROBE_FAILED,
            "the server advertised a malformed tools capability",
        )


def _handshake(
    proc: Any,
    reader: _StdioReader,
    deadline: float,
    *,
    sensitive_values: tuple[str, ...] = (),
    metadata_classes: set[str] | None = None,
) -> _Handshake:
    """Run the minimum standards-compatible handshake for the frozen profile."""

    classes = metadata_classes if metadata_classes is not None else set()

    _write_message(
        proc,
        {
            "jsonrpc": "2.0",
            "id": _INITIALIZE_REQUEST_ID,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                # ToolBridge implements no optional client capability, so it
                # advertises none rather than over-claiming.
                "capabilities": {},
                "clientInfo": {"name": MCP_CLIENT_NAME, "version": PACKAGE_VERSION},
            },
        },
    )

    init_result = _require_result(_await_response(reader, _INITIALIZE_REQUEST_ID, deadline))
    _validate_negotiation(init_result)
    # Server identity is inbound metadata too: it reaches McpDiscoveryResult and
    # Provenance, so it goes through the same sanitisation path.
    server_name, server_version = _server_identity(init_result)
    server_name = _sanitize_string(server_name, classes, sensitive_values)
    server_version = _sanitize_string(server_version, classes, sensitive_values)

    # The one protocol notification required for correctness (MCP lifecycle):
    # the server may not serve requests before receiving it.
    _write_message(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})

    _write_message(
        proc,
        {
            "jsonrpc": "2.0",
            "id": _TOOLS_LIST_REQUEST_ID,
            "method": "tools/list",
            "params": {},
        },
    )
    tools_result = _require_result(_await_response(reader, _TOOLS_LIST_REQUEST_ID, deadline))

    tools = tools_result.get("tools")
    if not isinstance(tools, list):
        raise _ProtocolError(
            ErrorCode.PARSE_FAILED,
            AvailabilityReason.PROBE_FAILED,
            "the tools/list result did not contain a tools array",
        )
    next_cursor = tools_result.get("nextCursor")
    return _Handshake(
        tools=tuple(tools),
        server_name=server_name,
        server_version=server_version,
        protocol_version=MCP_PROTOCOL_VERSION,
        next_cursor_present=isinstance(next_cursor, str) and next_cursor != "",
    )


# --- inbound metadata sanitisation ----------------------------------------


def _sanitize_string(
    value: str | None,
    classes: set[str],
    sensitive_values: tuple[str, ...],
) -> str | None:
    """Redact one inbound metadata string, recording any pattern classes."""

    if value is None:
        return None
    result = redact_text(value, sensitive_values=sensitive_values)
    classes.update(result.pattern_classes)
    return result.text


def _redact_metadata(
    value: Any,
    classes: set[str],
    sensitive_values: tuple[str, ...] = (),
) -> Any:
    """Recursively redact untrusted inbound tool metadata.

    Runs BEFORE normalization and descriptor construction so a secret-looking
    value can never enter product evidence. Both mapping *values* and mapping
    *keys* are inbound metadata and are scanned. Metadata is never interpreted —
    it stays inert data.

    Raises :class:`_MetadataKeyCollision` if redaction would collapse two
    distinct keys into one.
    """

    if isinstance(value, str):
        result = redact_text(value, sensitive_values=sensitive_values)
        classes.update(result.pattern_classes)
        return result.text
    if isinstance(value, Mapping):
        return _redact_mapping(value, classes, sensitive_values)
    if isinstance(value, (list, tuple)):
        return [
            _redact_metadata(item, classes, sensitive_values) for item in value
        ]
    return value


def _redact_mapping(
    value: Mapping[Any, Any],
    classes: set[str],
    sensitive_values: tuple[str, ...],
) -> dict[Any, Any]:
    """Redact a mapping's keys and values, refusing silent key collisions."""

    redacted: dict[Any, Any] = {}
    for key, item in value.items():
        clean_key = key
        if isinstance(key, str):
            key_result = redact_text(key, sensitive_values=sensitive_values)
            classes.update(key_result.pattern_classes)
            clean_key = key_result.text
        if clean_key in redacted:
            raise _MetadataKeyCollision
        redacted[clean_key] = _redact_metadata(item, classes, sensitive_values)
    return redacted


def _canonical_entry_bytes(entry: Mapping[str, Any]) -> bytes:
    return json.dumps(
        entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _schema_block_for(value: Any) -> tuple[Any, set[ErrorCode]]:
    """Normalize one declared ``inputSchema`` using the M2 layer only."""

    if value is None:
        return None, set()

    if isinstance(value, Mapping):
        result = normalize_schema(value, InputCategory.MAPPING)
    else:
        # Malformed metadata: a declared inputSchema that is not an object.
        # Route it through M2's declared-JSON path so the INVALID status is
        # produced by the normalization layer rather than invented here.
        text = json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        result = normalize_schema(text, InputCategory.DECLARED_JSON_TEXT)

    codes: set[ErrorCode] = set()
    if ErrorCode.SCHEMA_INVALID in result.diagnostics:
        codes.add(ErrorCode.SCHEMA_INVALID)
    if ErrorCode.BOUND_EXCEEDED in result.diagnostics:
        codes.add(ErrorCode.BOUND_EXCEEDED)
    return result.schema_block, codes


def _map_tools(
    spec: McpServerSpec,
    handshake: _Handshake,
    *,
    availability_status: AvailabilityStatus,
    availability_reason: AvailabilityReason,
    metadata_classes: set[str],
    sensitive_values: tuple[str, ...],
) -> tuple[tuple[ToolDescriptor, ...], set[ErrorCode], int, int]:
    """Map validated, sanitized tool entries onto descriptors.

    Returns ``(descriptors, diagnostics, reported_count, key_collisions)``.
    """

    diagnostics: set[ErrorCode] = set()

    usable: list[Mapping[str, Any]] = []
    key_collisions = 0
    for entry in handshake.tools:
        if not isinstance(entry, Mapping):
            diagnostics.add(ErrorCode.PARSE_FAILED)
            continue
        try:
            clean = _redact_metadata(entry, metadata_classes, sensitive_values)
        except _MetadataKeyCollision:
            # Redaction collapsed two distinct keys. The entry cannot be
            # represented faithfully, so it is dropped with explicit evidence
            # rather than silently overwriting one of the two values.
            key_collisions += 1
            diagnostics.add(ErrorCode.PARSE_FAILED)
            continue
        name = clean.get("name")
        if not isinstance(name, str) or name == "":
            diagnostics.add(ErrorCode.NAME_INVALID)
            continue
        usable.append(clean)

    # Deterministic order over the COMPLETE candidate set: name first, then the
    # canonical bytes of the entry, so equal names never fall back to server
    # enumeration order.
    usable.sort(key=lambda item: (item["name"], _canonical_entry_bytes(item)))

    reported_count = len(handshake.tools)
    # D18: the bound applies to what the SOURCE REPORTED, regardless of how many
    # entries survive structural validation.
    if reported_count > MCP_MAX_TOOLS_PER_SOURCE:
        diagnostics.add(ErrorCode.BOUND_EXCEEDED)
    if len(usable) > MCP_MAX_TOOLS_PER_SOURCE:
        diagnostics.add(ErrorCode.BOUND_EXCEEDED)
        usable = usable[:MCP_MAX_TOOLS_PER_SOURCE]

    descriptors: list[ToolDescriptor] = []
    seen_names: set[str] = set()
    for entry in usable:
        name = entry["name"]
        if name in seen_names:
            # Duplicate tool names share one identity. No fake suffix is
            # invented; M3 owns duplicate containment.
            diagnostics.add(ErrorCode.DUPLICATE_ID)
        seen_names.add(name)

        raw_description = entry.get("description")
        description: str | None = None
        if isinstance(raw_description, str) and raw_description != "":
            if len(raw_description) > DESCRIPTION_MAX_CHARS:
                description = raw_description[:DESCRIPTION_MAX_CHARS]
                diagnostics.add(ErrorCode.BOUND_EXCEEDED)
            else:
                description = raw_description

        raw_title = entry.get("title")
        display_name = raw_title if isinstance(raw_title, str) and raw_title else None

        schema_block, schema_codes = _schema_block_for(entry.get("inputSchema"))
        diagnostics |= schema_codes

        # Per-descriptor provenance: this digest describes the sanitized
        # tool-entry evidence THIS descriptor was built from — not the whole
        # tools/list collection. Canonical JSON sorts object keys and preserves
        # array semantics, so the digest is stable across enumeration order and
        # changes only when this tool's own metadata changes.
        tool_evidence = build_raw_evidence(entry, RawFormat.JSON)

        descriptors.append(
            ToolDescriptor(
                tool_id=build_tool_id(SourceType.MCP, spec.source_id, name),
                canonical_name=name,
                source=ToolSource(source_type=SourceType.MCP, source_id=spec.source_id),
                display_name=display_name,
                description=description,
                input_schema=schema_block,
                capabilities=(
                    CapabilityBinding(
                        capability=MCP_TOOL_CAPABILITY,
                        binding_origin=BindingOrigin.ADAPTER_DEFAULT,
                        evidence="mcp:discovery",
                    ),
                ),
                availability=Availability(
                    availability_status=availability_status,
                    reason=availability_reason,
                ),
                provenance=Provenance(
                    source_type=SourceType.MCP,
                    source_id=spec.source_id,
                    source_version=handshake.server_version,
                    raw_digest=tool_evidence.raw_digest,
                    raw_size=tool_evidence.raw_size,
                    raw_truncated=tool_evidence.raw_truncated,
                    raw_format=tool_evidence.raw_format,
                ),
            )
        )

    return tuple(descriptors), diagnostics, reported_count, key_collisions


def _empty_capture(stream: str) -> SanitizedCapture:
    return SanitizedCapture(stream=stream)


def _result(
    spec: McpServerSpec,
    *,
    status: AvailabilityStatus,
    reason: AvailabilityReason,
    exit_code: int | None,
    stderr: SanitizedCapture,
    descriptors: tuple[ToolDescriptor, ...] = (),
    diagnostics: set[ErrorCode] | None = None,
    handshake: _Handshake | None = None,
    reported_count: int = 0,
    server_terminated: bool = False,
    tools_capability_advertised: bool = True,
    metadata_redacted: bool = False,
    metadata_pattern_classes: tuple[str, ...] = (),
    metadata_key_collisions: int = 0,
) -> McpDiscoveryResult:
    return McpDiscoveryResult(
        source_id=spec.source_id,
        descriptors=descriptors,
        probe_result=ProbeResult(
            probe_id=MCP_HANDSHAKE_PROBE_ID,
            availability_status=status,
            reason=reason,
            exit_code=exit_code,
            stdout_truncated=False,
            stderr_truncated=stderr.truncated,
            redacted=stderr.redacted or metadata_redacted,
        ),
        diagnostics=tuple(diagnostics or ()),
        server_name=handshake.server_name if handshake else None,
        server_version=handshake.server_version if handshake else None,
        protocol_version=handshake.protocol_version if handshake else None,
        reported_tool_count=reported_count,
        next_cursor_present=bool(handshake.next_cursor_present) if handshake else False,
        secret_guard=stderr.secret_guard,
        server_terminated=server_terminated,
        tools_capability_advertised=tools_capability_advertised,
        metadata_redacted=metadata_redacted,
        metadata_pattern_classes=tuple(sorted(metadata_pattern_classes)),
        metadata_key_collisions=metadata_key_collisions,
        stderr=stderr,
    )


def discover_mcp_tools(spec: McpServerSpec) -> McpDiscoveryResult:
    """Discover the tools exposed by one MCP server, once.

    Never fails open: only a fully validated ``initialize`` + ``tools/list``
    exchange over the bounded stdio protocol can produce descriptors.
    """

    child_env = build_child_env(spec.probe.env_names)
    sensitive_values = forwarded_values(child_env)
    cwd = neutral_cwd()

    try:
        proc = spawn_bounded(spec.probe.argv, child_env, cwd, stdin_pipe=True)
    except FileNotFoundError:
        return _result(
            spec,
            status=AvailabilityStatus.UNKNOWN,
            reason=AvailabilityReason.PROBE_MISSING,
            exit_code=None,
            stderr=_empty_capture("stderr"),
            diagnostics={ErrorCode.SOURCE_UNAVAILABLE},
        )
    except OSError:
        return _result(
            spec,
            status=AvailabilityStatus.UNAVAILABLE,
            reason=AvailabilityReason.PROBE_FAILED,
            exit_code=None,
            stderr=_empty_capture("stderr"),
            diagnostics={ErrorCode.PROBE_FAILED},
        )

    err_channel = start_capture(proc.stderr)
    deadline = time.monotonic() + spec.probe.timeout_seconds
    reader = _StdioReader(proc.stdout)

    metadata_classes: set[str] = set()
    handshake: _Handshake | None = None
    error: Exception | None = None
    try:
        handshake = _handshake(
            proc,
            reader,
            deadline,
            sensitive_values=sensitive_values,
            metadata_classes=metadata_classes,
        )
    except _ToolsCapabilityAbsent:
        error = _ToolsCapabilityAbsent()
    except _ProtocolError as exc:
        error = exc
    except (OSError, ValueError):
        error = _ProtocolError(
            ErrorCode.PROBE_FAILED,
            AvailabilityReason.PROBE_FAILED,
            "the stdio channel failed",
        )

    # MCP stdio closes the input stream first. Cap the cooperative wait by the
    # remaining probe time and retain termination for a server that stays alive.
    if proc.stdin is not None:
        with suppress(OSError):
            proc.stdin.close()
    if handshake is not None:
        grace = min(0.5, max(0.0, deadline - time.monotonic()))
        with suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=grace)
    terminate_and_reap(proc)
    if proc.poll() is not None:
        err_channel.thread.join(0.25)
    stop_captures((err_channel,))
    join_captures((err_channel,))

    stderr = sanitize_capture(
        "stderr", err_channel.holder, sensitive_values=sensitive_values
    )
    server_terminated = proc.poll() is not None
    exit_code = proc.returncode

    if isinstance(error, _ToolsCapabilityAbsent):
        # The handshake succeeded but the server declares no tools capability,
        # so tools/list is never issued. Degrade explicitly; never claim a
        # pristine success.
        return _result(
            spec,
            status=AvailabilityStatus.DEGRADED,
            reason=AvailabilityReason.PROBE_PARTIAL,
            exit_code=exit_code,
            stderr=stderr,
            server_terminated=server_terminated,
            tools_capability_advertised=False,
            metadata_redacted=bool(metadata_classes),
            metadata_pattern_classes=tuple(sorted(metadata_classes)),
        )

    if isinstance(error, _ProtocolError):
        return _result(
            spec,
            status=AvailabilityStatus.UNAVAILABLE,
            reason=error.reason,
            exit_code=exit_code,
            stderr=stderr,
            diagnostics={error.code},
            server_terminated=server_terminated,
            metadata_redacted=bool(metadata_classes),
            metadata_pattern_classes=tuple(sorted(metadata_classes)),
        )

    if handshake is None:
        return _result(
            spec,
            status=AvailabilityStatus.UNAVAILABLE,
            reason=AvailabilityReason.PROBE_FAILED,
            exit_code=exit_code,
            stderr=stderr,
            diagnostics={ErrorCode.PROBE_FAILED},
            server_terminated=server_terminated,
            metadata_redacted=bool(metadata_classes),
            metadata_pattern_classes=tuple(sorted(metadata_classes)),
        )

    descriptors, diagnostics, reported_count, key_collisions = _map_tools(
        spec,
        handshake,
        availability_status=AvailabilityStatus.AVAILABLE,
        availability_reason=AvailabilityReason.PROBE_OK,
        metadata_classes=metadata_classes,
        sensitive_values=sensitive_values,
    )
    metadata_redacted = bool(metadata_classes)

    # A single-page listing is partial evidence, never a complete claim, and
    # redacted inbound metadata (or a dropped colliding entry) means the
    # discovery is not pristine. The pagination marker, the redaction flag and
    # the collision count are themselves the evidence (M1's ErrorCode enum is
    # frozen, so no new code is invented for them).
    degraded = (
        bool(diagnostics & _DEGRADING_CODES)
        or handshake.next_cursor_present
        or metadata_redacted
        or key_collisions > 0
    )
    status = AvailabilityStatus.DEGRADED if degraded else AvailabilityStatus.AVAILABLE
    reason = (
        AvailabilityReason.PROBE_PARTIAL if degraded else AvailabilityReason.PROBE_OK
    )

    if degraded:
        descriptors = tuple(
            descriptor.model_copy(
                update={
                    "availability": Availability(
                        availability_status=status, reason=reason
                    )
                }
            )
            for descriptor in descriptors
        )

    return _result(
        spec,
        status=status,
        reason=reason,
        exit_code=exit_code,
        stderr=stderr,
        descriptors=descriptors,
        diagnostics=diagnostics,
        handshake=handshake,
        reported_count=reported_count,
        server_terminated=server_terminated,
        metadata_redacted=metadata_redacted,
        metadata_pattern_classes=tuple(sorted(metadata_classes)),
        metadata_key_collisions=key_collisions,
    )


__all__ = [
    "MCP_CLIENT_NAME",
    "MCP_MAX_MESSAGE_BYTES",
    "MCP_MAX_TOOLS_PER_SOURCE",
    "MCP_PROTOCOL_PROFILE",
    "MCP_PROTOCOL_VERSION",
    "MCP_TOOL_CAPABILITY",
    "McpDiscoveryResult",
    "McpServerSpec",
    "discover_mcp_tools",
    "mcp_server_spec",
]

"""UPG5 -- the backend adapter: an extension tool actually executes.

Plan section 9 UPG5 exit condition:

    "... 真实测试 MCP server 被调用并回填 ... 禁用立即阻止新派发并处理在途动作。"

**The gap this closes.** The bridge registered contributed tools into the manifest, so they
appeared in the model schema and had a dispatch registration -- but there was no adapter
behind them. A call would have reached the Broker, resolved a registration, and stopped at the
adapter table. A tool with no adapter is a tool that cannot run, so "reachable" was still
only half true.

**One adapter serves every contributed tool of one server.** The extension id names the
process; the tool id names the call inside it. Making one adapter class per tool would spawn a
process per tool, and a server is a session, not a routine -- so the adapter map is keyed by
extension id and holds ONE `McpProcess` per server.

**The effect class is still not decided here.** The registration the Broker resolved carries it,
and this adapter never reclassifies. That keeps the single-authority rule: the descriptor from
the trusted manifest is the only place a tool's safety class comes from.

**A server that will not answer is UNKNOWN, not an empty answer.** Section 14 applies: the
absence of a reply cannot prove the absence of an effect, so a timeout or a dead server yields
an unknown outcome rather than a clean empty string.
"""

from __future__ import annotations

import json
import hashlib
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from .extension_processes import SERVER, McpProcess, ServerRefusal
from .tools import ToolInvocation, ToolOutcome
from .workspace_tool_family import MAX_COMMAND_OUTPUT_BYTES, _digest


def _bounded(text: str) -> str:
    """Clip an answer to the same bound every other adapter uses."""
    encoded = str(text).encode("utf-8")[:MAX_COMMAND_OUTPUT_BYTES]
    return encoded.decode("utf-8", errors="ignore")


@dataclass
class ExtensionToolAdapter:
    """Dispatches one extension's contributed tools over whichever transport it declared.

    Holds one session per extension id. The process starts on first use rather than at
    construction, because a server that is never called should never have been started -- and
    starting one eagerly would let a discovered-but-disabled extension spawn a process.
    """

    extension_id: str
    workspace_root: Path
    cwd: Path | None = None
    command: tuple[str, ...] = ()
    #: The transport this extension declared. `None` keeps the stdio default, so an adapter built
    #: the old way behaves the old way -- the transport is an ADDITION to the decision, not a
    #: change to the default.
    transport: str = "stdio"
    #: The endpoint for the HTTP transport. Required when `transport` is streamable_http; an
    #: adapter that declares HTTP with no endpoint refuses rather than guessing a URL.
    http_endpoint: str = ""
    #: The HTTP transport callable, injected for the same reason Core injects it: it makes every
    #: branch testable without a network. `None` when the transport is stdio.
    http_transport: Any = None
    #: Set only by the trusted extension-family constructor; endpoint policy stays closed by
    #: default and numeric loopback is for disposable local fixtures only.
    allow_loopback_http: bool = False
    allowed_tool_ids: tuple[str, ...] = ()
    #: The live session for the declared transport. Both transports answer a request with the
    #: same shape, so `invoke` never branches on which one this is -- a transport-dependent
    #: answer shape would be a second code path to keep correct.
    session: Any = None
    process: Any = None
    invocations: list = field(default_factory=list)
    spawn_failure: str = ""
    #: Per-request deadline. A hung server must not wedge the run, so this is a field rather
    #: than a literal in the call -- a caller with a shorter budget (a test, a tight run) states
    #: it instead of inheriting one.
    request_timeout_s: float = 30.0
    #: True once `close()` has run. Exposed so a disposal pass can tell "I stopped something"
    #: from "this was already stopped" -- which is the difference a count of 1 vs 0 reports.
    closed: bool = False
    available_tool_ids: tuple[str, ...] = ()
    native_required: bool = False

    def _server(self):
        """The live session for the DECLARED transport. Returns None when it will not start."""
        if self.native_required:
            self.spawn_failure='MCP_NATIVE_STARTUP_CONTRACT_REQUIRED'
            return None
        if self.closed:
            self.spawn_failure = self.spawn_failure or "the extension adapter is closed"
            return None
        if self.spawn_failure:
            # A failed initialization/handshake is terminal for this adapter. Never reuse the
            # closed process/session or retry an unpinned protocol on a later call.
            return None
        if self.session is not None:
            return self.session
        declared = str(self.transport or "stdio")
        if declared == "streamable_http":
            from .extension_http import HttpMcpSession

            if not self.http_transport:
                # An HTTP session with no transport cannot reach anything, and inventing one
                # would put an unconfigured network path into a tool surface that is supposed
                # to be config-gated (section 6.3).
                self.spawn_failure = "no HTTP transport is configured"
                return None
            if not self.http_endpoint:
                self.spawn_failure = "no endpoint is configured for the HTTP transport"
                return None
            session = HttpMcpSession(
                endpoint=self.http_endpoint, transport=self.http_transport,
                timeout_s=self.request_timeout_s,
                allow_loopback=self.allow_loopback_http,
            )
            # The session is KEPT even when start() refuses. Discarding it would lose the
            # reason -- the refusal text is the only explanation a reader gets -- and a
            # diagnostics surface could not then show which transport was chosen. An object
            # that refuses every request is not the same as an object that never existed.
            self.session = session
            ok, detail = session.start()
            if not ok:
                self.spawn_failure = detail or "the HTTP session would not start"
                return None
            if not self._initialize_mcp(session):
                session.close()
                return None
            return session
        if declared != "stdio":
            # An unknown transport is refused rather than treated as stdio: 'we do not know
            # what this is' must not become 'it is the one we happen to implement'.
            self.spawn_failure = "unknown transport " + repr(declared)
            return None
        if self.command:
            process = McpProcess(command=self.command, cwd=self.cwd)
        else:
            process = McpProcess(command=(sys.executable, str(SERVER)), cwd=self.cwd)
        ok, detail = process.start()
        if not ok:
            self.spawn_failure = detail or "the server would not start"
            return None
        self.process = process
        self.session = process
        if not self._initialize_mcp(process):
            process.close()
            return None
        return self.session

    def _initialize_mcp(self, session) -> bool:
        """Perform the MCP initialize/initialized/tools-list exchange before dispatch."""
        initialized = session.request("initialize", {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "zonghe-runtime", "version": "1"},
        }, timeout_s=self.request_timeout_s)
        if not initialized.ok:
            self.spawn_failure = "MCP initialize refused: " + str(initialized.detail)
            return False
        reply = initialized.payload
        if not isinstance(reply, Mapping) or reply.get("protocolVersion") != "2025-03-26":
            self.spawn_failure = "MCP initialize returned an unknown protocol version"
            return False
        if not isinstance(reply.get("capabilities"), Mapping) or not isinstance(reply.get("serverInfo"), Mapping):
            self.spawn_failure = "MCP initialize returned an invalid server description"
            return False
        notified = session.notify("notifications/initialized")
        if not (notified is True or getattr(notified, "ok", False)):
            self.spawn_failure = "MCP initialized notification failed"
            return False
        listed = session.request("tools/list", {}, timeout_s=self.request_timeout_s)
        if not listed.ok:
            self.spawn_failure = "MCP tools/list refused: " + str(listed.detail)
            return False
        values = listed.payload.get("tools") if isinstance(listed.payload, Mapping) else None
        if not isinstance(values, list):
            self.spawn_failure = "MCP tools/list returned an invalid tool list"
            return False
        names = []
        for item in values:
            if not isinstance(item, Mapping) or not isinstance(item.get("name"), str) or not item["name"]:
                self.spawn_failure = "MCP tools/list returned an invalid tool declaration"
                return False
            names.append(item["name"])
        if len(names) != len(set(names)):
            self.spawn_failure = "MCP tools/list returned duplicate tool names"
            return False
        self.available_tool_ids = tuple(sorted(names))
        return True

    def invoke(self, invocation: ToolInvocation) -> ToolOutcome:
        """Run one call. The tool id selects the call inside the server."""
        self.invocations.append(invocation)
        process = self._server()
        if process is None:
            return self._refused(
                invocation, "the extension server is not running: " + self.spawn_failure
            )
        if invocation.tool_id not in self.available_tool_ids:
            return self._refused(invocation, "the MCP server did not list this tool")
        if self.allowed_tool_ids and invocation.tool_id not in self.allowed_tool_ids:
            return self._refused(invocation, "the enabled extension did not contribute this tool")
        reply = process.request(
            "tools/call",
            {"name": invocation.tool_id, "arguments": dict(invocation.args or {})},
            timeout_s=self.request_timeout_s,
        )
        if reply.ok:
            body = json.dumps(reply.payload, sort_keys=True, ensure_ascii=False)
            encoded = body.encode("utf-8")
            captured = encoded[:MAX_COMMAND_OUTPUT_BYTES]
            bounded_body = captured.decode("utf-8", errors="ignore")
            return ToolOutcome(
                attempt_id=invocation.attempt_id,
                payload=bounded_body,
                payload_digest=_digest(body),
                # The receipt names the server that produced it, so a reader can tell an
                # extension effect from a builtin one without trusting a log line.
                effect_receipt="mcp:" + self.extension_id + ":" + invocation.tool_id,
                affected_paths=(),
                capture_complete=len(encoded) <= MAX_COMMAND_OUTPUT_BYTES,
                output_bytes=len(captured),
                output_digest=hashlib.sha256(captured).hexdigest(),
            )
        if reply.refusal is ServerRefusal.TIMED_OUT:
            # No answer cannot prove no effect: the server may have run and lost its reply.
            return ToolOutcome(
                attempt_id=invocation.attempt_id,
                payload="",
                payload_digest="",
                outcome_unknown=True,
                effect_receipt="mcp:" + self.extension_id + ":timeout",
                affected_paths=(),
            )
        return self._refused(
            invocation, "the extension server refused the call: " + reply.detail
        )

    def _refused(self, invocation: ToolInvocation, reason: str) -> ToolOutcome:
        """failed=True and no receipt: the adapter declined, so no effect happened."""
        return ToolOutcome(
            attempt_id=invocation.attempt_id,
            payload=reason,
            payload_digest=_digest(reason),
            failed=True,
            effect_receipt="",
            affected_paths=(),
        )

    def close(self) -> int:
        """End the session. Idempotent, and the session never outlives the adapter."""
        if self.closed:
            # Already disposed. Returning 0 rather than a process code keeps "how many did I
            # stop" answerable without a second bool the caller has to track.
            return 0
        self.closed = True
        if self.session is None:
            return 0
        # stdio reaps a process; HTTP has none to reap. Both answer close() -> int, so a caller
        # never needs to know which transport this adapter declared.
        return self.session.close()


def extension_adapters(
    contributed: Mapping[str, tuple[str, ...]],
    *,
    workspace_root: Path,
    transports: Mapping[str, str] | None = None,
    endpoints: Mapping[str, str] | None = None,
    http_transport_for: Any = None,
    allow_loopback_http: bool = False,
    commands: Mapping[str, tuple[str, ...]] | None = None,
    working_directories: Mapping[str, Path] | None = None,
) -> dict[str, ExtensionToolAdapter]:
    """One adapter per extension, reused by every tool id that extension contributes.

    The returned map is keyed by tool id, because that is what the Broker routes by -- but the
    VALUES are shared, so two tools from one server reach one process. Two entries pointing at
    the same object is deliberate: two separate adapters would start two servers for one
    extension, which is not what "one extension" means.

    `transports`, `endpoints` and `http_transport_for` are how the manifest's declaration
    reaches the adapter. Omitting them keeps the stdio default, so a caller built the old way
    behaves the old way -- the declaration is an ADDITION to the decision, not a change to it.
    """
    declared_transports = dict(transports or {})
    declared_endpoints = dict(endpoints or {})
    declared_commands = dict(commands or {})
    declared_working_directories = dict(working_directories or {})
    adapters: dict[str, ExtensionToolAdapter] = {}
    for extension_id, tool_ids in contributed.items():
        name = str(extension_id)
        adapter = ExtensionToolAdapter(
            extension_id=name,
            workspace_root=Path(workspace_root),
            command=tuple(declared_commands.get(name, ())),
            cwd=Path(declared_working_directories[name]) if name in declared_working_directories else None,
            # The transport the manifest declared for THIS extension. An absent entry is
            # stdio, which is the same default the extension itself uses, so nothing is
            # invented here -- the adapter merely stops assuming it for every extension.
            transport=declared_transports.get(name, "stdio"),
            http_endpoint=declared_endpoints.get(name, ""),
            http_transport=(
                http_transport_for(name) if callable(http_transport_for) else None
            ),
            allow_loopback_http=bool(allow_loopback_http),
            allowed_tool_ids=tuple(str(tool_id) for tool_id in tool_ids),
        )
        for tool_id in tool_ids:
            tool = str(tool_id)
            if tool in adapters:
                # A collision here means two extensions believe they own one tool name. The
                # manifest refuses the second registration, so an adapter map that quietly
                # overwrote would route one extension's call to the other's server -- a
                # cross-tenant effect class, which is precisely what the manifest refuses.
                raise ValueError(
                    f"two extensions contribute the tool {tool!r}; the manifest refuses the "
                    "second registration, so the adapter must not silently pick one"
                )
            adapters[tool] = adapter
    return adapters

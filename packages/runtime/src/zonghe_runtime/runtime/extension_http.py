"""UPG5 -- the Streamable HTTP transport for MCP, built on the tool surface's own guard.

Plan section 6.3 names TWO transports for MCP: MCP must at minimum support stdio and
config-gated Streamable HTTP. The stdio half is delivered and measured in earlier rounds; this
module is the HTTP half.

**Why this reuses the tool surface's own address guard rather than writing a second one.** A
second guard is a second policy: the two drift, and the version a hostile server meets is
whichever one its author forgot to update. Reusing it means there is ONE address policy in the
codebase and the extension channel is subject to it by construction.

**A redirect is a refusal here, not a followed hop.** That is deliberately stricter than
web_fetch, and the right direction for an extension channel: there is no user-visible content to
protect, only a request/response session that must not be steered somewhere the operator did
not configure.

**Config-gated, per 6.3.** An extension whose HTTP transport is not configured cannot open a
session, and the extension registry already refuses to enable it. The answer is therefore the
same however the question is asked.

**The reply contract is the stdio one.** A caller (the adapter) does not branch on which
transport a server chose, because a transport-dependent answer shape is a second code path to
keep correct.
"""

from __future__ import annotations

import json
import ipaddress
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping
from urllib.parse import urlsplit


class HttpMcpRefusal(str, Enum):
    """Why an HTTP session could not be used. Closed and actionable."""

    NOT_CONFIGURED = "NOT_CONFIGURED"
    BAD_URL = "BAD_URL"
    PRIVATE_TARGET = "PRIVATE_TARGET"
    REDIRECT = "REDIRECT"
    BAD_STATUS = "BAD_STATUS"
    MALFORMED_REPLY = "MALFORMED_REPLY"
    ID_MISMATCH = "ID_MISMATCH"
    SERVER_ERROR = "SERVER_ERROR"
    TRANSPORT_FAILED = "TRANSPORT_FAILED"


@dataclass(frozen=True)
class HttpReply:
    """The transport-neutral answer. Same field names as the stdio `ServerReply`."""

    request_id: str
    ok: bool
    outcome: str = ""
    payload: Mapping[str, Any] = field(default_factory=dict)
    refusal: HttpMcpRefusal | None = None
    detail: str = ""


@dataclass
class HttpMcpSession:
    """One MCP session over Streamable HTTP. Deliberately holds no process: there is none to
    reap, so `close()` is a state change and not a kill.
    """

    endpoint: str = ""
    transport: Any = None
    timeout_s: float = 15.0
    #: The only exception to the public-address guard. Trusted test constructors may opt in
    #: for a disposable numeric-loopback fixture; hostnames and production profiles remain refused.
    allow_loopback: bool = False
    requests: list = field(default_factory=list)
    closed: bool = False
    #: True once start() succeeded. A request on an unstarted session is refused rather than
    #: attempted: the address guard runs at START, so an unguarded request is a request that
    #: never had its endpoint checked.
    started: bool = False

    def start(self) -> tuple[bool, str]:
        """Open the session. Refuses when the endpoint or the transport is missing."""
        from .tool_adapters import NetworkRefused, validate_public_url

        if self.closed:
            return False, "the session is closed"
        if not str(self.endpoint).strip():
            return False, "no endpoint is configured for this extension's HTTP transport"
        if self.transport is None:
            return False, "no HTTP transport is configured for this session"
        # The guard runs at session START, not per request: an endpoint that becomes private
        # later must not be reachable on an already-open session.
        if self.allow_loopback:
            try:
                parsed = urlsplit(self.endpoint)
                address = ipaddress.ip_address(parsed.hostname or "")
                _ = parsed.port
                if (parsed.scheme != "http" or not address.is_loopback or parsed.username
                        or parsed.password or parsed.query or parsed.fragment):
                    raise ValueError("loopback fixture endpoint must be a plain numeric HTTP loopback URL")
                self.endpoint = self.endpoint
            except (ValueError, TypeError) as exc:
                return False, HttpMcpRefusal.BAD_URL.value + ": " + str(exc)
        else:
            try:
                self.endpoint = validate_public_url(self.endpoint)
            except NetworkRefused as exc:
                reason = str(exc)
                if "private" in reason or "loopback" in reason:
                    return False, HttpMcpRefusal.PRIVATE_TARGET.value + ": " + reason
                return False, HttpMcpRefusal.BAD_URL.value + ": " + reason
        self.started = True
        return True, ""

    def request(
        self,
        method: str,
        params: Mapping[str, Any] | None = None,
        *,
        timeout_s: float | None = None,
        request_id: str = "",
    ) -> HttpReply:
        """One request, answered in the stdio reply shape."""
        if not self.started:
            # Refused BEFORE the transport is touched. Sending first and checking later would
            # mean the request already left for an address nobody validated.
            return HttpReply(
                "", False, refusal=HttpMcpRefusal.NOT_CONFIGURED,
                detail="the session was never started, so its endpoint was never validated",
            )
        rid = request_id or f"req-{len(self.requests) + 1}"
        self.requests.append(rid)
        frame = {"jsonrpc": "2.0", "id": rid, "method": str(method)}
        if params:
            frame["params"] = dict(params)
        body = json.dumps(frame).encode("utf-8")
        try:
            status, headers, payload = self.transport(
                self.endpoint, body, timeout_s or self.timeout_s
            )
        except Exception as exc:  # noqa: BLE001 - a failed transport is a refusal, not a crash
            return HttpReply(
                rid, False, refusal=HttpMcpRefusal.TRANSPORT_FAILED, detail=str(exc)
            )
        headers = dict(headers or {})
        if status in (301, 302, 303, 307, 308):
            # Stricter than a web fetch on purpose: nothing here is user-visible content, so
            # there is nothing a redirect legitimately protects. The session stays where the
            # operator pointed it.
            return HttpReply(
                rid, False, refusal=HttpMcpRefusal.REDIRECT,
                detail="the server offered a redirect to " + repr(headers.get("location", "")),
            )
        if status >= 400:
            return HttpReply(
                rid, False, refusal=HttpMcpRefusal.BAD_STATUS, detail="HTTP " + str(status)
            )
        try:
            document = json.loads(payload.decode("utf-8"))
        except (ValueError, TypeError):
            return HttpReply(rid, False, refusal=HttpMcpRefusal.MALFORMED_REPLY)
        if not isinstance(document, dict) or str(document.get("id")) != rid:
            return HttpReply(rid, False, refusal=HttpMcpRefusal.ID_MISMATCH)
        if "error" in document:
            error = document["error"] or {}
            return HttpReply(
                rid, False, refusal=HttpMcpRefusal.SERVER_ERROR,
                detail=str(error.get("message", error)),
            )
        result = document.get("result")
        if not isinstance(result, dict):
            return HttpReply(rid, False, refusal=HttpMcpRefusal.MALFORMED_REPLY)
        return HttpReply(
            rid, True, outcome=str(result.get("outcome", "")), payload=result
        )

    def notify(self, method: str, params: Mapping[str, Any] | None = None) -> HttpReply:
        """Send a Streamable HTTP notification, which has no JSON-RPC id or result body."""
        if not self.started:
            return HttpReply("", False, refusal=HttpMcpRefusal.NOT_CONFIGURED,
                             detail="the session was never started")
        frame = {"jsonrpc": "2.0", "method": str(method)}
        if params:
            frame["params"] = dict(params)
        try:
            status, headers, payload = self.transport(
                self.endpoint, json.dumps(frame).encode("utf-8"), self.timeout_s
            )
        except Exception as exc:  # noqa: BLE001 - notification failure is not agreement
            return HttpReply("", False, refusal=HttpMcpRefusal.TRANSPORT_FAILED, detail=str(exc))
        headers = dict(headers or {})
        if status in (301, 302, 303, 307, 308):
            return HttpReply("", False, refusal=HttpMcpRefusal.REDIRECT,
                             detail="the server offered a redirect")
        if status >= 400 or status not in (200, 202, 204):
            return HttpReply("", False, refusal=HttpMcpRefusal.BAD_STATUS,
                             detail="HTTP " + str(status))
        if payload:
            try:
                document = json.loads(payload.decode("utf-8"))
            except (ValueError, TypeError):
                return HttpReply("", False, refusal=HttpMcpRefusal.MALFORMED_REPLY)
            if isinstance(document, dict) and "error" in document:
                return HttpReply("", False, refusal=HttpMcpRefusal.SERVER_ERROR,
                                 detail=str((document.get("error") or {}).get("message", "notification failed")))
        return HttpReply("", True)

    def close(self) -> int:
        """Nothing to reap. Idempotent, and the state is recorded rather than implied."""
        self.started = False
        self.closed = True
        return 0

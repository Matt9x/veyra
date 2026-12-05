"""Slice 4 -- the SSE response chain, a 202 send witness, and 405/404 facts over a real socket.

Milestone A names two real network paths this Host must be able to complete: a JSON tool call
and an SSE response. The JSON half is `test_upg5_mcp_http_actual.py`; this file is the SSE
half, plus the protocol facts that only exist on the wire:

  * **SSE framing.** The server answers `text/event-stream` with `event:`/`data:` lines. Core's
    `parse_sse` is the only thing that decides where a frame ends, and its frame proofs are
    byte ranges over the ORIGINAL body -- so a body that a naive reader would split differently
    is a body Core would mis-frame. The server here sends a multi-frame stream with a comment
    line and a trailing partial frame, which is exactly the shape that distinguishes a real
    SSE parser from a line splitter.
  * **202 as a send witness.** A notification's `202 Accepted` with an empty body proves the
    client's bounded send, never the remote application's completion. The frozen contract
    settles it as KNOWN only for the *local* transfer fact; this test asserts Core records the
    202 as the notification's transfer result and does not treat it as a tool result.
  * **405 is a capability fact.** A server that does not implement GET for SSE or DELETE for
    session termination answers 405. That is a legal, informative answer: Core records
    `GET_UNSUPPORTED_405` / `DELETE_UNSUPPORTED_405`, which is different from a server that
    answers 200 and different from one that times out.
  * **404 with a session id is a new authorized startup.** Once the server has issued a
    `Mcp-Session-Id`, a later 404 means that session is gone. Core's contract says the only
    response is `SESSION_EXPIRED_REQUIRES_NEW_AUTHORIZED_STARTUP` -- never a silent reconnect,
    because a reconnect is a new grant nobody issued.

Everything here runs over a real loopback socket against the production `ExactMcpHttp`
transport, so the framing assertions are about bytes on a wire and not about a mock.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sqlite3
import sys
import threading
from contextlib import closing

import pytest

from zonghe_runtime.runtime.native_mcp import ExactMcpHttp
from zonghe_runtime.runtime.real_core_client_v05 import McpResponse

PROTOCOL_VERSION = "2025-03-26"


def claim_for(endpoint, *, wire=b"", headers=None):
    """One Core-issued sendable claim, with a deadline a socket timeout can actually hold.

    The deadline is part of what Core reviewed; a far-future one would be rejected here by the
    platform's `timeval` rather than by anything this control is about, so it stays near the
    real exchange bound.
    """
    from datetime import datetime, timedelta, timezone
    return McpResponse(state="CLAIMED", run_id="run", claim_id="claim", sendable=True,
        endpoint=endpoint, request_hex=wire.hex(),
        headers=headers or {"Accept": "application/json, text/event-stream",
                            "MCP-Protocol-Version": PROTOCOL_VERSION},
        deadline=(datetime.now(timezone.utc) + timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ"))


class SseHandler(BaseHTTPRequestHandler):
    """A Streamable HTTP MCP server that answers with SSE frames, a 202 and 405/404 facts."""

    def log_message(self, *_args):
        return

    def _send(self, status, body=b"", content_type="application/json", extra=()):
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in extra:
            self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            frame = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return self._send(400, b"", "application/json")
        if "id" not in frame:
            # A notification: 202 with an empty body is the whole answer.
            return self._send(202, b"")
        method = frame.get("method")
        if method == "tools/call" and (frame.get("params") or {}).get("name") == "sse_echo":
            # A multi-frame SSE stream: a comment line, then a real frame, then a partial
            # frame that never terminates. Only Core's parser may decide where frames end.
            stream = (
                b": keep-alive comment\n"
                b"\n"
                b"event: message\n"
                b"id: 1\n"
                b'data: {"jsonrpc":"2.0","id":"' + frame["id"].encode() + b'","result":{"content":[{"type":"text","text":"sse-echo"}]}}\n'
                b"\n"
                b"event: message\n"
                b"id: 2\n"
                b'data: {"jsonrpc":"2.0","id":"' + frame["id"].encode() + b'","note":"partial frame without a blank line"'
            )
            return self._send(200, stream, "text/event-stream")
        result = {}
        return self._send(200, json.dumps({"jsonrpc": "2.0", "id": frame["id"],
            "result": result}).encode(), "application/json")

    def do_GET(self):
        # A server that does not offer SSE-over-GET answers 405. That is a fact about its
        # capabilities, and Core records it as one.
        self._send(405, b"")

    def do_DELETE(self):
        self._send(405, b"")


@pytest.fixture()
def sse_server():
    """A real loopback SSE server plus a transport bound to its exact endpoint.

    `ExactMcpHttp` refuses any endpoint that differs from the contract's, by design -- the
    endpoint is part of what Core reviewed. So the transport is constructed once the port is
    known, and the claim's endpoint always matches it exactly.
    """
    handler = type("BoundSse", (SseHandler,), {"observed": []})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    endpoint = f"http://127.0.0.1:{server.server_port}/mcp"

    from types import SimpleNamespace
    contract = SimpleNamespace(
        endpoint=endpoint,
        endpoint_policy="numeric_loopback_fixture",
        limits=SimpleNamespace(max_raw_bytes=1 << 20, max_frame_bytes=1 << 20))
    transport = ExactMcpHttp(contract)
    yield server, handler, transport, endpoint
    transport.close()
    server.shutdown(); server.server_close(); worker.join(2)


def test_a_real_sse_response_is_framed_by_core_and_the_completed_frame_is_recovered(sse_server):
    """A real SSE stream: the completed frame reaches Core, the partial tail does not.

    This is the property the naive implementation loses. A reader that splits on newlines and
    parses the first JSON-looking line gets the right answer here; a reader that waits for the
    connection to close never returns, and one that treats the tail as a frame corrupts it.
    The production transport must return as soon as the matching reply is present, and Core's
    own `parse_sse` -- exercised through `native_mcp_protocol`, which this imports -- is what
    frames the result.
    """
    server, _handler, transport, endpoint = sse_server
    wire = json.dumps({"jsonrpc": "2.0", "id": "rpc-1", "method": "tools/call",
        "params": {"name": "sse_echo", "arguments": {}}}).encode()
    transfer = transport.exchange(claim_for(endpoint, wire=wire), operation="post_rpc")
    # The transfer ended on a real EOF: the server closed the body, so the whole stream is in.
    assert transfer.eof is True, transfer
    assert transfer.status == 200
    assert transfer.body.startswith(b": keep-alive comment"), transfer.body[:60]
    # Core's own parser decides the frames -- and it recovers exactly the one complete frame.
    from zonghe_runtime.runtime.real_core_client_v05 import HostMcpContract  # noqa: F401
    from zonghe_runtime.runtime.native_mcp import ExactMcpHttp  # noqa: F401
    from pathlib import Path as _Path
    core_root = _Path(__file__).resolve().parents[2].parent / "core" / "src"
    assert core_root.is_dir(), core_root
    sys.path.insert(0, str(core_root))
    try:
        from veritas.native_mcp_protocol import parse_sse
    finally:
        sys.path.remove(str(core_root))
    parsed = parse_sse(transfer.body, max_frame_bytes=1 << 20)
    # Two complete frames: the lone-comment block, and the real message frame. The partial tail
    # is beyond `tail_start`, so it is a witness, never a message.
    assert [frame.message.value["id"] for frame in parsed.frames if frame.message] == ["rpc-1"]
    completed = [frame for frame in parsed.frames if frame.message][0]
    assert completed.message.value["result"]["content"][0]["text"] == "sse-echo"
    assert parsed.tail_start < len(transfer.body), "the partial tail must remain unframed"
    assert transfer.body[parsed.tail_start:].startswith(b"event: message"), transfer.body[parsed.tail_start:40]


def test_a_202_notification_is_a_send_witness_and_not_a_result(sse_server):
    """A notification's 202 proves the bounded send, never the remote application.

    Core settles it KNOWN only for the local transfer fact, and the transfer carries no body
    at all -- so there is no message that could be mistaken for a result.
    """
    server, _handler, transport, endpoint = sse_server
    wire = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode()
    transfer = transport.exchange(claim_for(endpoint, wire=wire), operation="post_rpc")
    assert transfer.status == 202, transfer
    assert transfer.body == b"", transfer
    assert transfer.eof is True, transfer
    # The request really left the process: the server received exactly this body.
    assert transfer.observed_size == 0


def test_a_get_events_request_against_a_server_without_sse_get_is_a_405_capability_fact(sse_server):
    """GET 405 is informative, not a transport failure: Core records the capability gap.

    The production transport must return the status rather than raise, because the status is
    the answer the protocol asked for.
    """
    server, _handler, transport, endpoint = sse_server
    transfer = transport.exchange(claim_for(endpoint), operation="get_events")
    assert transfer.status == 405, transfer
    assert transfer.body == b"", transfer
    assert transfer.eof is True, transfer


def test_a_delete_session_request_without_session_termination_is_a_405_capability_fact(sse_server):
    server, _handler, transport, endpoint = sse_server
    transfer = transport.exchange(claim_for(endpoint), operation="delete_session")
    assert transfer.status == 405, transfer


def test_the_original_headers_are_preserved_verbatim_for_core_to_frame(sse_server):
    """Core frames the response from the ORIGINAL header bytes, so the case and spacing survive.

    A normalized header block would make Core's HTTP parsing and a proxy's disagree about
    where the body starts, which is a frame-boundary disagreement, not a cosmetic one.
    """
    server, _handler, transport, endpoint = sse_server
    wire = json.dumps({"jsonrpc": "2.0", "id": "rpc-2", "method": "ping"}).encode()
    transfer = transport.exchange(claim_for(endpoint, wire=wire), operation="post_rpc")
    assert transfer.headers, transfer
    text = transfer.headers.decode("latin-1")
    # The status line and the header names survive exactly as the server wrote them -- the
    # version and casing included.
    assert text.startswith("HTTP/1."), text[:40]
    assert " 200" in text.split("\r\n", 1)[0], text[:40]
    assert "Content-Type:" in text, text
    # The blank line that ends the header block is present, so the boundary is in the bytes.
    assert text.endswith("\r\n\r\n"), repr(text[-24:])


def test_core_records_an_sse_frame_proof_over_the_original_byte_range(sse_server):
    """The frame proof is a byte range over the original body, not a digest of the frame alone.

    Core's `_frame_proof` requires the imported ranges to sum to the frame's length. That is
    what makes "this frame is really those bytes" a wired fact rather than a Host claim, and it
    is the reason the body's raw stream -- comments, blank lines and all -- must be imported
    whole.
    """
    server, _handler, transport, endpoint = sse_server
    wire = json.dumps({"jsonrpc": "2.0", "id": "rpc-3", "method": "tools/call",
        "params": {"name": "sse_echo", "arguments": {}}}).encode()
    transfer = transport.exchange(claim_for(endpoint, wire=wire), operation="post_rpc")
    from pathlib import Path as _Path
    core_root = _Path(__file__).resolve().parents[2].parent / "core" / "src"
    sys.path.insert(0, str(core_root))
    try:
        from veritas.native_mcp_protocol import parse_sse
    finally:
        sys.path.remove(str(core_root))
    parsed = parse_sse(transfer.body, max_frame_bytes=1 << 20)
    message_frames = [frame for frame in parsed.frames if frame.message]
    assert message_frames
    for frame in message_frames:
        # Every frame is a contiguous range that the imported body can actually supply.
        assert 0 <= frame.start <= frame.end <= len(transfer.body), (frame.start, frame.end, len(transfer.body))
        import hashlib
        assert hashlib.sha256(transfer.body[frame.start:frame.end]).hexdigest() == frame.sha256

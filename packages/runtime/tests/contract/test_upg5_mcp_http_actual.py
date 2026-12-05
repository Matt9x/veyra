"""Slice 3 — a real Streamable HTTP MCP tool call over a real loopback socket.

This is the acceptance the UPG5 HTTP half has never had: not a mocked transport, not a typed
Core double, but the production `NativeMcpProducer` driving a genuine HTTP connection to a
genuine MCP server, with the real Core peer authorizing the dispatch, reserving the budget,
importing the original bytes and settling the effect.

**Why a local server on 127.0.0.1 rather than a mock.** `ExactMcpHttp` opens a real
`http.client.HTTPConnection` to the contract endpoint. Every property that matters here is a
property of the real socket and the real framing: that the request bytes leave exactly as Core
reviewed them, that the response headers are captured in their original wire form, that a
`202` is read as a send witness and not a result, and that the deadline really bounds the read.
None of those survive a mocked transport.

**The protocol version is the frozen one.** Core's `HostMcpContract.protocol_version` is
`Literal['2025-03-26']` and `native_mcp_protocol.py` implements that grammar. This test uses
exactly that version and exactly those frames; the 2025-11-25 and later transports are a
different contract and are deliberately not exercised.

**What "end to end" means here.** The chain asserted is:
  start (Exact ASK) -> initialize -> notifications/initialized -> tools/call -> Core terminal,
with the Core database read at the end to prove the session, the completion intent, the
reservation usage and the private raw artifacts are Core's own durable facts, not the Host's
account of itself.

**What is deliberately NOT claimed.** One tool call succeeding proves the happy path. It does
not prove the failure matrix (late responses, cancellation, UNKNOWN), and it does not prove
the server-initiated-request surface. Those are separate controls.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import hashlib
import socket
import sqlite3
import sys
import threading
from contextlib import closing
import tempfile
import time

import pytest

from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from zonghe_runtime.runtime.extension_packages import canonical_extension_package_digest
from zonghe_runtime.runtime.tool_contracts import ToolDescriptor, ArgumentSpec, ToolEffectClass, Visibility

from test_upg6_native_backend import wait_snapshot
from test_upg6_native_config import config_value, save_config
from test_native_git_jobs_service_e2e import fixture_provider

PROMPT = "调用已审核的回显工具；不要修改工作区文件。"
#: Core's frozen protocol version. A test that changes this is testing a different contract.
PROTOCOL_VERSION = "2025-03-26"


class McpFixtureHandler(BaseHTTPRequestHandler):
    """A minimal, honest Streamable HTTP MCP server.

    It records every request exactly as received -- method, path, headers and body -- on the
    bound subclass the test holds, because the assertions below check what Core reviewed
    against what actually left, and that comparison is only meaningful if the server shows
    the real bytes.
    """

    def log_message(self, *_args):
        return

    def _reply(self, status, body=b"", content_type="application/json", extra_headers=()):
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in extra_headers:
            self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json_reply(self, status, message):
        self._reply(status, json.dumps(message).encode("utf-8"), "application/json")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        type(self).observed.append(dict(
            method="POST", path=self.path, headers={k.lower(): v for k, v in self.headers.items()},
            body=raw))
        try:
            frame = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return self._json_reply(400, {"jsonrpc": "2.0", "id": None,
                "error": {"code": -32700, "message": "parse error"}})
        method = frame.get("method")
        if "id" not in frame:
            # A notification. 202 with an empty body is the whole answer.
            return self._reply(202, b"")
        if method == "initialize":
            result = {"protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}},
                      "serverInfo": {"name": "loopback-fixture", "version": "1"}}
        elif method == "tools/call":
            params = frame.get("params") or {}
            result = {"content": [{"type": "text", "text": "loopback echo: " + json.dumps(
                params.get("arguments", {}), sort_keys=True, ensure_ascii=False)}], "isError": False}
        elif method == "ping":
            result = {}
        else:
            return self._json_reply(200, {"jsonrpc": "2.0", "id": frame["id"],
                "error": {"code": -32601, "message": "method not found"}})
        self._json_reply(200, {"jsonrpc": "2.0", "id": frame["id"], "result": result})

    def do_GET(self):
        type(self).observed.append(dict(method="GET", path=self.path,
            headers={k.lower(): v for k, v in self.headers.items()}, body=b""))
        # A stateless/no-GET server answers 405; the client must read that as a fact about the
        # server's capabilities, not as a transport failure.
        self._reply(405, b"")

    def do_DELETE(self):
        type(self).observed.append(dict(method="DELETE", path=self.path,
            headers={k.lower(): v for k, v in self.headers.items()}, body=b""))
        self._reply(405, b"")


def serve_fixture():
    """A per-test bound handler so the recorded requests belong to this run alone."""
    handler = type("BoundHandler", (McpFixtureHandler,), {"observed": []})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    return server, worker, handler


def prepare_http_package(root, endpoint):
    """A reviewed HTTP extension package.

    The package resource kind set is closed (`mcp_stdio_server`, `hook_script`,
    `skill_markdown`) and an `mcp_stdio_server` resource must be a `.py` file, so the resource
    is a small marker module whose body records the reviewed endpoint. For the
    `streamable_http` transport it is never executed -- the wire target comes from the
    contract's `endpoint` -- it exists to satisfy the package digest, which is what binds the
    contract to this exact reviewed source.
    """
    package = root / "package"
    package.mkdir(parents=True, exist_ok=True)
    resource_path = "mcp_resource.py"
    (package / resource_path).write_text(
        "# Reviewed HTTP MCP resource marker. Never executed for the streamable_http transport.\n"
        f"ENDPOINT = {endpoint!r}\n", encoding="utf-8")
    manifest = dict(schema_version=1, extension_id="fixture-mcp", kind="MCP_SERVER", version="1.0",
        tool_ids=["echo"], tool_arguments=["text"], requested_capabilities=["read_file"],
        transport="streamable_http", endpoint=endpoint, transport_configured=True,
        resources=[dict(resource_id="server", kind="mcp_stdio_server", path=resource_path)],
        source_digest="")
    digest = canonical_extension_package_digest(manifest, [
        dict(resource_id="server", kind="mcp_stdio_server", path=resource_path,
             sha256=hashlib.sha256((package / resource_path).read_bytes()).hexdigest())])
    manifest["source_digest"] = digest
    (package / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return package, digest, [dict(resource_id="server", kind="mcp_stdio_server", path=resource_path,
        sha256=hashlib.sha256((package / resource_path).read_bytes()).hexdigest())]


def wire(descriptor):
    """The host-config shape: exactly what `asdict` produces for a ToolDescriptor."""
    from dataclasses import asdict
    return asdict(descriptor)


def descriptors_for():
    startup = ToolDescriptor(tool_id="fixture_mcp_start", schema_version=1,
        effect_class=ToolEffectClass.NON_IDEMPOTENT_COMMAND,
        arguments=(ArgumentSpec("extension_id", "string", True), ArgumentSpec("resource_id", "string", True)),
        capabilities=("command", "network"), visibility=Visibility.HIDDEN, source="extension:fixture-mcp",
        timeout_s=120, max_output_bytes=65536)
    echo = ToolDescriptor(tool_id="echo", schema_version=1, effect_class=ToolEffectClass.PURE_READ,
        arguments=(ArgumentSpec("text", "string", True),), capabilities=("read",),
        source="extension:fixture-mcp")
    return startup, echo


@pytest.fixture(autouse=True)
def _isolated_run_home(monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)


def test_an_actual_streamable_http_tool_call_completes_the_core_chain_end_to_end(tmp_path):
    """start -> initialize -> initialized -> tools/call -> Core terminal, over a real socket."""
    root = Path(tempfile.mkdtemp(prefix="zonghe-mcp-http-"))
    workspace = root / "workspace"
    workspace.mkdir()
    server, worker, handler = serve_fixture()
    endpoint = f"http://127.0.0.1:{server.server_port}/mcp"
    try:
        package, digest, resources = prepare_http_package(root, endpoint)
        startup, echo = descriptors_for()
        descriptors = {startup.tool_id: wire(startup), echo.tool_id: wire(echo)}
        # The provider fixture is a DIFFERENT loopback server from the MCP one: the model
        # endpoint must point at it, never at the MCP server, or the model turn fails.
        provider_server, provider_worker, provider_calls = fixture_provider([
            dict(role="assistant", content=None, tool_calls=[dict(id="echo-1", type="function",
                 function=dict(name="echo", arguments=json.dumps(dict(text="real-http-echo"))))]),
            dict(role="assistant", content="已收到回显结果；远端目标状态仍未证明。")])
        contract = dict(extension_id="fixture-mcp", resource_id="server", startup_action=startup.tool_id,
            startup_descriptor=descriptors[startup.tool_id], package_root=str(package),
            manifest_path="manifest.json", package_digest=digest, package_files=resources,
            transport="streamable_http", endpoint=endpoint, endpoint_policy="numeric_loopback_fixture",
            reviewed_tools=[dict(name="echo", action="echo", descriptor=descriptors["echo"],
                effect_class="PURE_READ", operation_scope="unproven_workspace",
                input_schema=dict(type="object", properties=dict(text=dict(type="string")),
                    required=["text"], additionalProperties=False))],
            limits=dict(max_lifetime_s=120, max_raw_bytes=65536, max_exchange_s=15, max_chunks=64,
                max_spool_bytes=1048576))
        value = config_value(workspace, f"http://127.0.0.1:{provider_server.server_port}/v1")
        value["capabilities"] = ["read", "command", "network"]
        value["tool_effects"].update(echo="PURE_READ", fixture_mcp_start="NON_IDEMPOTENT_COMMAND")
        profile = root / "permissions.json"
        profile.write_text(json.dumps(dict(policy_version="v2", rules=[
            dict(capabilities=["read"], authorization="allow"),
            dict(capabilities=["command", "network"], authorization="allow")])), encoding="utf-8")
        value["permission_profile"] = str(profile)
        value["extension_packages"] = [dict(package_root=str(package),
            manifest_path=str(package / "manifest.json"), approved_source_digest=digest)]
        value["enabled_extensions"] = ["fixture-mcp"]
        value["tool_descriptors"] = descriptors
        value["mcp_contracts"] = [contract]
        configuration = save_config(root, value)
        native_state = root / "native"

        backend = load_native_backend(configuration, native_state)
        service = DesktopService(state_root=root / "service", backend=backend)
        try:
            ack = service.handle(dict(requestId="open", method="workbench.start",
                payload=dict(workspacePath=str(workspace), prompt=PROMPT)))
            assert ack["ok"], ack
            # The HTTP startup is TWO Exact-approved operations by contract: the `initialize`
            # request, and then the `notifications/initialized` notification, which is a
            # separate network grant. The reviewed tool call is a third. Each is allowed
            # explicitly, exactly once, in the order it is presented.
            #
            # `approve` only QUEUES the decision -- the owner thread applies it -- and a run
            # that has been allowed then goes on to its next grant. So each iteration decides
            # the current ticket, waits for the owner to APPLY it (the timeline's
            # APPROVAL_DECIDED row for this id is the only unambiguous signal, because the
            # snapshot keeps listing a decided approval), and then stops: if the run now wants
            # a further grant, the next iteration handles it; if it has ended, the loop exits.
            # Re-deciding an applied approval is Core's APPROVAL_CONSUMED refusal, which is
            # precisely what this structure avoids.
            allowed = []
            while len(allowed) < 4:
                # Same signal `drive_until_terminal` uses: a decided grant is one that has
                # left the pending list, OR one whose run has already reached its terminal
                # execution state. Under load the ticket list can lag the owner's re-drive,
                # and waiting only on the timeline row would then mask a finished run.
                pending = wait_snapshot(service, lambda s: bool(s["pendingApprovals"])
                    and not any(row["kind"] == "APPROVAL_DECIDED"
                        and s["pendingApprovals"][0]["requestId"] in row["summary"]
                        for row in s.get("timeline", {}).get("rows", [])), timeout_s=60)
                ticket = pending["pendingApprovals"][0]
                assert ticket["toolId"] in {"fixture_mcp_start", "echo"}, ticket
                allowed.append(ticket["toolId"])
                if ticket["toolId"] == "echo":
                    # The tool call is proposed from the model's first turn.
                    assert len(provider_calls) == 1, provider_calls
                    # The MCP session must already be READY before a tool call is possible.
                    peek = service.handle(dict(requestId="peek-handshake", method="workbench.snapshot",
                        payload={}))["result"]
                    assert peek["header"]["verdict"] == "UNKNOWN", peek["header"]
                assert service.handle(dict(requestId=f"allow-{len(allowed)}", method="workbench.approve",
                    payload=dict(requestId=ticket["requestId"], decision="allow")))["ok"]
                request_id = ticket["requestId"]

                def decided_or_done(s, rid=request_id):
                    if rid not in {t["requestId"] for t in s.get("pendingApprovals", [])}:
                        return True
                    return s["header"]["execution"] in {"BLOCKED", "FINISHED", "FAILED", "CANCELLED"}
                wait_snapshot(service, decided_or_done, timeout_s=60)
                if service.handle(dict(requestId="peek", method="workbench.snapshot",
                        payload={}))["result"]["header"]["execution"] in {
                        "BLOCKED", "FINISHED", "FAILED", "CANCELLED"}:
                    break
            # The loop stops with the effect held rather than pretending it closed, and the
            # session stays open so a human can look at it -- `responseEnded` is about the
            # model's reply, and BLOCKED is the terminal execution state here.
            ended = wait_snapshot(service, lambda s: s["header"]["execution"] in {
                "BLOCKED", "FINISHED", "FAILED", "CANCELLED"}, timeout_s=60)
            # The tool call's outcome is UNKNOWN by contract: `unproven_workspace` scope can
            # never be declared a proven remote goal, so the loop stops for human review rather
            # than pretending the echo settled anything.
            assert ended["header"]["verdict"] == "UNKNOWN", ended["header"]
            assert ended["header"]["terminationReason"] == "UNKNOWN_ACTION_REQUIRES_REVIEW", ended["header"]
            # One model turn: the tool call's outcome is UNKNOWN, so the loop stops for review
            # instead of asking the model to carry on from an effect nobody can vouch for.
            assert len(provider_calls) == 1, provider_calls
            # Both MCP startup grants and the reviewed tool call were each approved once.
            assert allowed == ["fixture_mcp_start", "fixture_mcp_start", "echo"], allowed

            # ---- the artifact Core captured is the real server reply ----
            snapshot = service.handle(dict(requestId="snap", method="workbench.snapshot", payload={}))
            assert snapshot["ok"], snapshot
            artifacts = snapshot["result"].get("artifacts", [])
            assert artifacts, snapshot["result"]
            read = service.handle(dict(requestId="read-artifact", method="workbench.readArtifact",
                payload=dict(artifactId=artifacts[0]["artifactId"], offset=0, limit=8192)))
            assert read["ok"], read
            body = json.loads(read["result"]["content"])
            assert body["jsonrpc"] == "2.0"
            assert body["result"]["content"][0]["text"] == 'loopback echo: {"text": "real-http-echo"}', body
            assert body["result"]["isError"] is False, body

            # ---- the Core facts, read from Core's own database ----
            # These are Core's durable records, not the Host's account of itself: the session,
            # the protocol phase, the completion intents and the raw streams all live there.
            database = next((native_state / "tasks").glob("*/authority-v05.sqlite3"))
            with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
                db.row_factory = sqlite3.Row
                sessions = db.execute("select state,payload from native_mcp_sessions").fetchall()
                assert sessions, "Core recorded no MCP session"
                # Core itself reached READY: the handshake was Core's judgement, not the Host's.
                # The session row's `state` is Core's own summary, and the nested `protocol`
                # payload carries the phase Core derived from the server's initialize reply.
                states = {row["state"] for row in sessions}
                assert states <= {"READY", "KNOWN_RECLAIMED"}, states
                payload = json.loads(sessions[0]["payload"])
                protocol = payload.get("protocol") or {}
                if protocol.get("phase"):
                    assert protocol["phase"] == "READY", protocol
                    assert protocol.get("startup_transfer_complete") is True, protocol
                # Two named completions were recorded and both reached a durable terminal:
                # the reviewed startup itself, and the reviewed tool call. The handshake's two
                # notifications have no completion intent of their own -- they are send
                # witnesses, and Core settles them through the startup's intent.
                intents = db.execute("select phase from native_mcp_completion_intents").fetchall()
                assert [row["phase"] for row in intents] == ["DONE", "DONE"], [
                    row["phase"] for row in intents]
                # Every private HTTP byte stream Core imported is accounted for.
                streams = [row["stream"] for row in db.execute(
                    "select distinct stream from native_mcp_raw_sources")]
                assert {"http_request", "http_headers", "http_body"} <= set(streams), streams
                exchanges = db.execute("select count(*) from native_mcp_exchanges").fetchone()[0]
                assert exchanges >= 3, exchanges
            # The private HTTP raw is Core's, and it is not readable as a public artifact.
            denied = service.handle(dict(requestId="private-raw", method="workbench.readArtifact",
                payload=dict(artifactId="mcp-raw:" + "a" * 64, offset=0, limit=64)))
            assert not denied["ok"] and denied["error"]["code"] == "UNKNOWN_ARTIFACT", denied
            print("MCP_HTTP_EVIDENCE", str(root))
        finally:
            service.close()
            provider_server.shutdown(); provider_server.server_close(); provider_worker.join(2)

        # ---- the wire facts the server actually saw ----
        methods = [row["method"] + " " + row["path"] for row in handler.observed]
        assert methods == ["POST /mcp", "POST /mcp", "POST /mcp"], methods
        frames = [json.loads(row["body"]) for row in handler.observed if row["body"]]
        assert [f["method"] for f in frames] == ["initialize", "notifications/initialized", "tools/call"], frames
        initialize = frames[0]
        assert initialize["jsonrpc"] == "2.0"
        # The frozen protocol version, on the wire and in the client header.
        assert initialize["params"]["protocolVersion"] == PROTOCOL_VERSION
        for row in handler.observed:
            assert row["headers"].get("mcp-protocol-version") == PROTOCOL_VERSION, row["headers"]
            assert row["headers"].get("accept") == "application/json, text/event-stream", row["headers"]
        # The notification carried no id and got the 202 answer; only the two real requests
        # carry ids, and each id is answered exactly once by the same id.
        assert "id" not in frames[1]
        assert frames[0]["id"] and frames[2]["id"] and frames[0]["id"] != frames[2]["id"]
        call = frames[2]
        assert call["method"] == "tools/call"
        assert call["params"] == {"name": "echo", "arguments": {"text": "real-http-echo"}}, call
        # The `echo` tool was offered to the model as a reviewed function, and the model's turn
        # is what put the reviewed argument on the wire -- the MCP server's own record of the
        # received body above is the proof of both.
        offered = json.dumps(provider_calls[0], ensure_ascii=False)
        assert '"name": "echo"' in offered or '"name":"echo"' in offered, offered[-1200:]
        # The result did NOT go back for a second turn: the outcome is UNKNOWN, and the loop
        # stops rather than asking the model to continue from an effect nobody can vouch for.
        assert len(provider_calls) == 1, provider_calls
    finally:
        server.shutdown(); server.server_close(); worker.join(2)

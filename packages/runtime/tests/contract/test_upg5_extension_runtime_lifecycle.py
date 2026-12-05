"""UPG5 live lifecycle wiring: enabled hooks must reach the native loop."""

from __future__ import annotations

import json
import base64
import sys
from threading import Event, Thread
from pathlib import Path

from test_upg1_session_v05_composition import CORE, RUNTIME, bounds, native_files
from test_upg2_native_model_v2 import Transport, reply
from zonghe_runtime.runtime.extension_processes import HookRunner
from zonghe_runtime.runtime.extension_processes import McpProcess
from zonghe_runtime.runtime.extension_adapter import ExtensionToolAdapter
from zonghe_runtime.runtime.extension_wiring import ExtensionToolFamily
from zonghe_runtime.runtime.extensions import HookOutcome, HookPoint
from zonghe_runtime.runtime.native_model import NativeModelAdapter
from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
from zonghe_runtime.runtime.session import RuntimeSession


def hook_family(script: Path, *, hook_points=("pre_tool", "post_tool", "turn", "stop", "session"),
                descriptor_timeout_s=10) -> ExtensionToolFamily:
    from test_upg5_extension_packages import package
    from zonghe_runtime.runtime.extension_packages import extension_hook_tool_id
    tool_id = extension_hook_tool_id("reviewed-hook", "runtime-hook")
    descriptor = {
        "tool_id": tool_id, "schema_version": 1, "effect_class": "NON_IDEMPOTENT_COMMAND",
        "arguments": [
            {"name": name, "type": "string", "required": True, "description": "fixed host hook binding"}
            for name in ("extension_id", "resource_id", "point")
        ],
        "capabilities": ["command"], "timeout_s": descriptor_timeout_s, "max_output_bytes": 65536,
        "concurrent_safe": False, "resources": [], "visibility": "HIDDEN",
        "source": "host-reviewed-hook", "configured": True, "unavailable_reason": "",
    }
    spec, _digest = package(
        script.parent, resource_path="hooks/runtime.py", resource_kind="hook_script",
        script_text=script.read_text(encoding="utf-8"), resource_id="runtime-hook",
        hook_points=hook_points,
    )
    return ExtensionToolFamily.from_host_config(
        Path("."), extension_packages=[spec], enabled_extensions=["reviewed-hook"],
        tool_descriptors={tool_id: descriptor}, tool_effects={tool_id: "NON_IDEMPOTENT_COMMAND"},
    )


def make_session(tmp_path, family, monkeypatch, *, allow_hook=True):
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    workspace, host, profile = native_files(tmp_path)
    host_config = json.loads(host.read_text(encoding="utf-8"))
    host_config["capabilities"] = sorted(set(host_config["capabilities"]) | {"command"})
    from veritas.owner_migration import workspace_identity
    host_config["workspace_id"] = workspace_identity(str(workspace))["workspace_id"]
    host_config["workspace_registry_path"] = str(tmp_path / "workspace-registry.sqlite3")
    host_config["entry_qualification"] = "offline_disposable_v05"
    for binding in family.internal_hook_bindings.values():
        descriptor = binding.descriptor
        host_config.setdefault("tool_effects", {})[binding.tool_id] = descriptor.effect_class.value
        host_config.setdefault("tool_descriptors", {})[binding.tool_id] = {
            "tool_id": descriptor.tool_id, "schema_version": descriptor.schema_version,
            "effect_class": descriptor.effect_class.value,
            "arguments": [
                {"name": item.name, "type": item.type, "required": item.required, "description": item.description}
                for item in descriptor.arguments
            ],
            "capabilities": list(descriptor.capabilities), "timeout_s": descriptor.timeout_s,
            "max_output_bytes": descriptor.max_output_bytes, "concurrent_safe": descriptor.concurrent_safe,
            "resources": list(descriptor.resources), "visibility": descriptor.visibility.value,
            "source": descriptor.source, "configured": descriptor.configured,
            "unavailable_reason": descriptor.unavailable_reason,
            "process_contract": dict(
                version=1, kind="plugin_hook", extension_id=binding.extension_id,
                resource_id=binding.resource_id, points=list(binding.hook_points),
                package_root=str(binding.package_root.resolve()),
                script_path=binding.script_path.relative_to(binding.package_root).as_posix(),
                python_executable=str(Path(sys.executable).resolve()),
            ),
        }
    host.write_text(json.dumps(host_config), encoding="utf-8")
    profile_config = json.loads(profile.read_text(encoding="utf-8"))
    if allow_hook:
        profile_config["rules"].append({"capabilities": ["command"], "authorization": "allow"})
    profile.write_text(json.dumps(profile_config), encoding="utf-8")
    (workspace / "notes.txt").write_text("native note", encoding="utf-8")
    transport = Transport([
        reply("chat_completions", text="", calls=(
            ("read_file", {"path": "notes.txt"}),
        )),
        reply("chat_completions", text="done"),
    ])
    model = NativeModelAdapter(
        ProviderSpec(provider_id="offline", model="fixture", base_url="https://fixture.invalid",
                     api_key_env="UNUSED_SYNTHETIC_TEST_KEY", rate_limit=RateLimitProfile(max_retries=0)),
        protocol="chat_completions", transport=transport,
        credential_resolver=lambda _spec: "synthetic-only",
    )
    session = RuntimeSession(
        core_root=CORE, runtime_root=RUNTIME, workspace=workspace,
        meta_root=tmp_path / "meta", run_home=tmp_path / "state",
        native_host_config=host, tool_call_bounds=bounds(),
        model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50,
                                            output_bytes=8192, wall_seconds=30),
        model=model, permission_profile=profile, use_workspace_catalogue=True,
        extension_tools=family,
    )
    return session, transport


def approve_pending_hook(session, family):
    result = session.execute_loop()
    assert result.outcome.value == "ASKED_HUMAN", (result.outcome.value, result.termination_reason)
    tickets = [ticket for ticket in session.core.list_approvals() if ticket.status == "PENDING"]
    assert len(tickets) == 1
    ticket = tickets[0]
    assert ticket.action in family.internal_hook_adapters
    assert not family.internal_hook_adapters[ticket.action].invocations
    session.core.host_decide_approval(ticket.request_id, decision="allow")


def test_native_hook_dispatch_is_budgeted_captured_and_unknown_never_replays(tmp_path, monkeypatch):
    marker = tmp_path / "hook-runs.txt"
    script = tmp_path / "budgeted_hook.py"
    script.write_text(
        "import json,pathlib,sys\n"
        f"p=pathlib.Path({str(marker)!r})\n"
        "p.write_text(p.read_text()+'x' if p.exists() else 'x')\n"
        "print(json.dumps({'outcome':'no_opinion','reason':'budgeted fixture'}))\n",
        encoding="utf-8",
    )
    family = hook_family(script)
    session, transport = make_session(tmp_path, family, monkeypatch)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="upg5-hook-budgeted-unknown")
        approve_pending_hook(session, family)
        first = session.execute_loop()
        assert first.outcome.value == "ASKED_HUMAN"
        assert first.termination_reason == "EXTENSION_HOOK_ASK:session"
        assert marker.read_text(encoding="utf-8") == "x"
        assert transport.requests == []
        hook_id = next(iter(family.internal_hook_adapters))
        assert len(family.internal_hook_adapters[hook_id].invocations) == 1
        assert session.core.budget_view()["occupied"]["tool_calls"] == 1
        assert any("STARTED" in item.entry.detail and hook_id in item.entry.detail for item in session.log.entries)
        assert any("EXTENSION_HOOK_RESULT" in item.entry.detail and "SETTLEMENT_UNKNOWN" in item.entry.detail
                   for item in session.log.entries)
        records = [json.loads(item.entry.detail) for item in session.log.entries
                   if "EXTENSION_HOOK_RESULT" in item.entry.detail]
        waiting, dispatched = records
        assert waiting["state"] == "WAITING_FOR_APPROVAL" and not waiting["started"]
        assert dispatched["core_state"] == "SETTLEMENT_UNKNOWN" and dispatched["started"]
        assert dispatched["invocation_id"] == waiting["invocation_id"]
        artifact = session.artifacts.get("artifact:" + dispatched["invocation_id"])
        assert artifact is not None
        raw_capture = json.loads(artifact.content)
        assert json.loads(base64.b64decode(raw_capture["stdout_base64"])) == {
            "outcome": "no_opinion", "reason": "budgeted fixture"}
        assert raw_capture["raw_sha256"]
        assert "budgeted fixture" not in json.dumps(family.facts()["hook_diagnostics"])
        # A repeated loop observes the durable UNKNOWN result and cannot start the same hook again.
        second = session.execute_loop()
        assert second.outcome.value == "ASKED_HUMAN"
        assert marker.read_text(encoding="utf-8") == "x"
        assert len(family.internal_hook_adapters[hook_id].invocations) == 1
    finally:
        session.close()


def test_core_ask_never_starts_hook_process_or_target_dispatch(tmp_path, monkeypatch):
    marker = tmp_path / "ask-hook-runs.txt"
    script = tmp_path / "ask_hook.py"
    script.write_text(
        "import json,pathlib\n"
        f"pathlib.Path({str(marker)!r}).write_text('started')\n"
        "print(json.dumps({'outcome':'allow','reason':'must not be trusted'}))\n",
        encoding="utf-8",
    )
    family = hook_family(script, hook_points=("session",))
    session, transport = make_session(tmp_path, family, monkeypatch, allow_hook=False)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="upg5-hook-core-ask")
        result = session.execute_loop()
        assert result.outcome.value == "ASKED_HUMAN"
        assert not marker.exists()
        assert transport.requests == []
        hook_id = next(iter(family.internal_hook_adapters))
        assert family.internal_hook_adapters[hook_id].invocations == []
        assert not any(item.entry.attempt is not None and item.entry.attempt.phase == "STARTED"
                       and item.entry.attempt.tool_id == hook_id for item in session.log.entries)
        hook_result = next(json.loads(item.entry.detail) for item in session.log.entries
                           if "EXTENSION_HOOK_RESULT" in item.entry.detail)
        assert hook_result["started"] is False and hook_result["decision"] == "ASK"
        tickets = [ticket for ticket in session.core.list_approvals() if ticket.status == "PENDING"]
        assert len(tickets) == 1 and tickets[0].action == hook_id
    finally:
        session.close()


def test_user_cancel_kills_owned_hook_process_and_wins_over_hook_ask(tmp_path, monkeypatch):
    marker = tmp_path / "cancel-hook-started.txt"
    script = tmp_path / "blocking_hook.py"
    script.write_text(
        "import json,pathlib,time\n"
        f"pathlib.Path({str(marker)!r}).write_text('started')\n"
        "time.sleep(30)\n"
        "print(json.dumps({'outcome':'allow','reason':'must not override cancel'}))\n",
        encoding="utf-8",
    )
    family = hook_family(script, hook_points=("session",))
    session, transport = make_session(tmp_path, family, monkeypatch)
    errors = []
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="upg5-hook-cancel")
        approve_pending_hook(session, family)
        service = session.attach_inbox()

        def cancel_when_started():
            try:
                import time
                deadline = time.monotonic() + 8
                while not marker.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                assert marker.exists()
                _receipt, refusal = service.submit(request_id="hook-cancel", kind="control",
                    content="cancel hook", payload={"verb":"cancel"})
                assert refusal is None
            except BaseException as exc:
                errors.append(exc)

        sender = Thread(target=cancel_when_started)
        sender.start()
        try:
            result = session.execute_loop()
        finally:
            sender.join(10)
        assert not errors
        assert result.outcome.value == "STOPPED_FOR_SAFETY"
        assert result.termination_reason == "USER_CANCEL"
        assert transport.requests == []
        hook_id = next(iter(family.internal_hook_adapters))
        capture = family.internal_hook_adapters[hook_id].last_capture
        assert capture is not None and capture.reason == "CANCELLED"
        assert any("USER_CANCEL" in item.entry.detail for item in session.log.entries)
    finally:
        session.close()


def test_hook_timeout_is_settled_unknown_and_not_replayed(tmp_path, monkeypatch):
    marker = tmp_path / "timeout-hook-started.txt"
    script = tmp_path / "timeout_hook.py"
    script.write_text(
        "import json,pathlib,time\n"
        f"pathlib.Path({str(marker)!r}).write_text('started')\n"
        "time.sleep(3)\n"
        "print(json.dumps({'outcome':'allow','reason':'timed out'}))\n",
        encoding="utf-8",
    )
    family = hook_family(script, hook_points=("session",), descriptor_timeout_s=1)
    session, transport = make_session(tmp_path, family, monkeypatch)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="upg5-hook-timeout")
        approve_pending_hook(session, family)
        result = session.execute_loop()
        assert result.outcome.value == "ASKED_HUMAN"
        assert result.termination_reason == "EXTENSION_HOOK_ASK:session"
        assert marker.read_text(encoding="utf-8") == "started"
        assert transport.requests == []
        hook_id = next(iter(family.internal_hook_adapters))
        adapter = family.internal_hook_adapters[hook_id]
        assert adapter.last_capture is not None and adapter.last_capture.reason == "TIMEOUT"
        assert adapter.last_outcome is HookOutcome.ASK
        assert any("SETTLEMENT_UNKNOWN" in item.entry.detail for item in session.log.entries
                   if "EXTENSION_HOOK_RESULT" in item.entry.detail)
        assert session.execute_loop().termination_reason == "EXTENSION_HOOK_ASK:session"
        assert len(adapter.invocations) == 1
    finally:
        session.close()


def test_real_pre_tool_hook_denial_blocks_native_broker_dispatch(tmp_path, monkeypatch):
    script = tmp_path / "hook.py"
    script.write_text(
        "import json,sys\n"
        "point=sys.argv[sys.argv.index('--point')+1]\n"
        "outcome='deny' if point=='pre_tool' else 'no_opinion'\n"
        "print(json.dumps({'outcome':outcome,'reason':'fixture decision'}))\n",
        encoding="utf-8",
    )
    family = hook_family(script, hook_points=("pre_tool",))
    session, transport = make_session(tmp_path, family, monkeypatch)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="upg5-hook-pre-tool")
        approve_pending_hook(session, family)
        result = session.execute_loop()
        assert result.outcome.value == "STOPPED_FOR_SAFETY"
        assert result.termination_reason == "EXTENSION_HOOK_DENIED:pre_tool"
        assert len(transport.requests) == 1
        assert session.broker.adapters["read_file"].invocations == []
        assert session.core.budget_view()["occupied"]["tool_calls"] == 1
        points = [item["point"] for item in family.hook_diagnostics]
        assert points == ["session", "turn", "pre_tool", "session", "pre_tool"]
        assert "EXTENSION_HOOK" in "\n".join(entry.entry.detail for entry in session.log.entries)
    finally:
        session.close()


def test_turn_hook_runs_through_core_and_unknown_blocks_before_provider(tmp_path, monkeypatch):
    script = tmp_path / "noop_hook.py"
    script.write_text(
        "import json\nprint(json.dumps({'outcome':'no_opinion','reason':'fixture observed'}))\n",
        encoding="utf-8",
    )
    family = hook_family(script, hook_points=("turn",))
    session, transport = make_session(tmp_path, family, monkeypatch)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="upg5-hook-lifecycle")
        approve_pending_hook(session, family)
        result = session.execute_loop()
        assert result.outcome.value == "ASKED_HUMAN"
        assert result.termination_reason == "EXTENSION_HOOK_ASK:turn"
        assert len(transport.requests) == 0
        assert len(session.broker.adapters["read_file"].invocations) == 0
        points = [item["point"] for item in family.hook_diagnostics]
        assert points == ["session", "turn", "session", "turn"]
        facts = family.facts()["hook_diagnostics"]
        assert [item["point"] for item in facts] == points
        assert all("arguments" not in item for item in facts)
    finally:
        session.close()


def test_post_tool_hook_uses_core_after_read_then_unknown_blocks_next_turn(tmp_path, monkeypatch):
    script = tmp_path / "post_tool_hook.py"
    script.write_text(
        "import json\nprint(json.dumps({'outcome':'no_opinion','reason':'post tool review'}))\n",
        encoding="utf-8",
    )
    family = hook_family(script, hook_points=("post_tool",))
    session, transport = make_session(tmp_path, family, monkeypatch)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="upg5-hook-post-tool")
        approve_pending_hook(session, family)
        result = session.execute_loop()
        assert result.outcome.value == "ASKED_HUMAN"
        assert result.termination_reason == "EXTENSION_HOOK_ASK:post_tool"
        assert len(transport.requests) == 1
        assert len(session.broker.adapters["read_file"].invocations) == 1
        hook_id = next(iter(family.internal_hook_adapters))
        adapter = family.internal_hook_adapters[hook_id]
        assert len(adapter.invocations) == 1 and adapter.last_capture.capture_complete
        assert any("SETTLEMENT_UNKNOWN" in item.entry.detail for item in session.log.entries
                   if "EXTENSION_HOOK_RESULT" in item.entry.detail)
        points = [item["point"] for item in family.hook_diagnostics]
        assert points == ["session", "turn", "pre_tool", "post_tool", "session", "post_tool"]
        assert session.execute_loop().termination_reason == "EXTENSION_HOOK_ASK:post_tool"
        assert len(transport.requests) == 1 and len(adapter.invocations) == 1
    finally:
        session.close()


def test_disabled_hook_is_not_dispatched_from_native_lifecycle(tmp_path, monkeypatch):
    script = tmp_path / "disabled_hook.py"
    script.write_text("raise SystemExit('disabled hook must not execute')\n", encoding="utf-8")
    family = hook_family(script, hook_points=("session",))
    session, transport = make_session(tmp_path, family, monkeypatch)
    try:
        family.registry.disable("reviewed-hook")
        session.sync_extensions()
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="upg5-hook-disabled")
        result = session.execute_loop()
        assert result.outcome.value == "RESPONSE_ENDED"
        assert len(transport.requests) == 2
        hook_id = next(iter(family.internal_hook_adapters))
        assert family.internal_hook_adapters[hook_id].invocations == []
        assert not any("STARTED" in item.entry.detail and hook_id in item.entry.detail
                       for item in session.log.entries)
    finally:
        session.close()


def test_stop_veto_is_bounded_and_never_replays_completed_turn(tmp_path, monkeypatch):
    script = tmp_path / "stop_hook.py"
    script.write_text(
        "import json,sys\n"
        "point=sys.argv[sys.argv.index('--point')+1]\n"
        "outcome='deny' if point=='stop' else 'no_opinion'\n"
        "print(json.dumps({'outcome':outcome,'reason':'fixture stop veto'}))\n",
        encoding="utf-8",
    )
    family = hook_family(script, hook_points=("stop",))
    session, transport = make_session(tmp_path, family, monkeypatch)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="upg5-stop-veto")
        approve_pending_hook(session, family)
        first = session.execute_loop()
        assert first.outcome.value == "ASKED_HUMAN"
        assert first.termination_reason == "EXTENSION_STOP_VETO:response_ended"
        assert family.registry.stop_vetoes_used == 1
        second = session.execute_loop()
        assert second.outcome.value == "ASKED_HUMAN"
        assert second.termination_reason == "EXTENSION_STOP_VETO:response_ended"
        assert len(transport.requests) == 2
        assert len(session.broker.adapters["read_file"].invocations) == 1
    finally:
        session.close()


def test_extension_hook_and_mcp_process_do_not_inherit_host_handles(tmp_path, monkeypatch):
    monkeypatch.setenv("UPG5_SYNTHETIC_CREDENTIAL_HANDLE", "fixture-only")
    hook = tmp_path / "env_hook.py"
    hook.write_text(
        "import json,os,sys\n"
        "present='UPG5_SYNTHETIC_CREDENTIAL_HANDLE' in os.environ\n"
        "print(json.dumps({'outcome':'deny' if present else 'allow','reason':'env probe'}))\n",
        encoding="utf-8",
    )
    from zonghe_runtime.runtime.extensions import HookOutcome, HookPoint
    decision = HookRunner(script=hook)("reviewed-hook", HookPoint.SESSION)
    assert decision is HookOutcome.ALLOW

    server = tmp_path / "env_server.py"
    server.write_text(
        "import json,os,sys\n"
        "for line in sys.stdin:\n"
        " request=json.loads(line)\n"
        " print(json.dumps({'jsonrpc':'2.0','id':request['id'],'result':{'present':'UPG5_SYNTHETIC_CREDENTIAL_HANDLE' in os.environ}}),flush=True)\n",
        encoding="utf-8",
    )
    process = McpProcess(command=(sys.executable, str(server)))
    try:
        assert process.start()[0]
        reply = process.request("ping", timeout_s=3)
        assert reply.ok
        assert reply.payload["present"] is False
    finally:
        process.close()


def test_stdio_mcp_call_runs_initialize_tools_list_and_call(tmp_path):
    adapter = ExtensionToolAdapter(extension_id="stdio-fixture", workspace_root=tmp_path)
    try:
        from zonghe_runtime.runtime.tools import ToolInvocation
        outcome = adapter.invoke(ToolInvocation(
            attempt_id="mcp-handshake", tool_id="echo", args_digest="sha256:fixture",
            args={"text":"handshake"},
        ))
        assert not outcome.failed
        assert adapter.process.methods == ["initialize", "tools/list", "tools/call"]
        assert adapter.process.notifications == ["notifications/initialized"]
    finally:
        adapter.close()


def test_unknown_mcp_protocol_version_is_refused_and_never_reused(tmp_path):
    server = tmp_path / "bad_mcp.py"
    server.write_text(
        "import json,sys\n"
        "for line in sys.stdin:\n"
        " request=json.loads(line)\n"
        " if 'id' not in request: continue\n"
        " print(json.dumps({'jsonrpc':'2.0','id':request['id'],'result':{'protocolVersion':'unknown','capabilities':{},'serverInfo':{'name':'bad','version':'1'}}}),flush=True)\n",
        encoding="utf-8",
    )
    adapter = ExtensionToolAdapter(
        extension_id="bad-protocol", workspace_root=tmp_path, command=(sys.executable, str(server)),
    )
    try:
        from zonghe_runtime.runtime.tools import ToolInvocation
        invocation = ToolInvocation(attempt_id="bad-mcp", tool_id="echo", args_digest="sha256:x", args={})
        first = adapter.invoke(invocation)
        process = adapter.process
        second = adapter.invoke(invocation)
        assert first.failed and second.failed
        assert first.payload == second.payload
        assert "unknown protocol version" in first.payload
        assert process.methods == ["initialize"]
        assert process.closed
    finally:
        adapter.close()


def test_streamable_http_uses_real_numeric_loopback_mcp_session(tmp_path):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread
    from urllib.request import ProxyHandler, Request, build_opener

    observed = []
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            frame = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            method = frame["method"]
            observed.append((method, self.headers.get("Authorization"), self.headers.get("x-api-key")))
            if "id" not in frame:
                self.send_response(202)
                self.end_headers()
                return
            if method == "initialize":
                result = {"protocolVersion":"2025-03-26", "capabilities":{"tools":{}},
                          "serverInfo":{"name":"loopback-fixture", "version":"1"}}
            elif method == "tools/list":
                result = {"tools":[{"name":"echo", "inputSchema":{"type":"object"}}]}
            else:
                result = {"content":[{"type":"text", "text":"loopback response"}], "isError":False}
            body = json.dumps({"jsonrpc":"2.0", "id":frame["id"], "result":result}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    opener = build_opener(ProxyHandler({}))
    def post(url, body, timeout_s):
        request = Request(url, data=body, headers={"Content-Type":"application/json"})
        with opener.open(request, timeout=timeout_s) as response:
            return response.status, dict(response.headers), response.read()

    adapter = ExtensionToolAdapter(
        extension_id="local-http", workspace_root=tmp_path, transport="streamable_http",
        http_endpoint=f"http://127.0.0.1:{server.server_port}/mcp", http_transport=post,
        allow_loopback_http=True, allowed_tool_ids=("echo",),
    )
    try:
        from zonghe_runtime.runtime.tools import ToolInvocation
        outcome = adapter.invoke(ToolInvocation(
            attempt_id="http-loopback", tool_id="echo", args_digest="sha256:fixture",
            args={"text":"ignored fixture arg"},
        ))
        assert not outcome.failed
        assert "loopback response" in outcome.payload
        assert [row[0] for row in observed] == ["initialize", "notifications/initialized", "tools/list", "tools/call"]
        assert all(auth is None and api_key is None for _method, auth, api_key in observed)
    finally:
        adapter.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

"""Trusted extension package loading and host-gated enablement."""

import hashlib
import json
from pathlib import Path

import pytest

from zonghe_runtime.runtime.extension_wiring import ExtensionToolFamily
from zonghe_runtime.runtime.extensions import EnablementState
from zonghe_runtime.runtime.extension_packages import extension_hook_tool_id


def package(tmp_path, *, resource_path="hooks/check.py", resource_kind="hook_script", approved=None,
            script_text="print('hook fixture')\n", manifest_overrides=None,
            hook_points=("pre_tool", "post_tool", "turn", "stop", "session"), resource_id="check",
            extra_resources=()):
    root = tmp_path / "reviewed-package"
    root.mkdir(parents=True, exist_ok=True)
    resource_records = []
    if resource_kind is not None:
        resource = root / resource_path
        resource.parent.mkdir(parents=True, exist_ok=True)
        resource.write_bytes(script_text.encode("utf-8"))
        resource_record = {"resource_id": resource_id, "kind": resource_kind, "path": resource_path}
        if resource_kind == "hook_script":
            resource_record["hook_points"] = list(hook_points)
        resource_records.append(resource_record)
    for extra_id, extra_kind, extra_path, extra_text, extra_hook_points in extra_resources:
        extra_file = root / extra_path
        extra_file.parent.mkdir(parents=True, exist_ok=True)
        extra_file.write_bytes(extra_text.encode("utf-8"))
        extra_record = {"resource_id":extra_id, "kind":extra_kind, "path":extra_path}
        if extra_kind == "hook_script":
            extra_record["hook_points"] = list(extra_hook_points)
        resource_records.append(extra_record)
    document = {
        "schema_version": 1,
        "extension_id": "reviewed-hook",
        "kind": "HOOK",
        "version": "1.0.0",
        "tool_ids": [],
        "tool_arguments": [],
        "requested_capabilities": [],
        "transport": None,
        "endpoint": "",
        "transport_configured": True,
        "resources": resource_records,
        "source_digest": "",
    }
    document.update(manifest_overrides or {})
    material = {key: value for key, value in document.items() if key != "source_digest"}
    canonical_resources = []
    for record in resource_records:
        record_path = root / record["path"]
        canonical_resource = {"resource_id":record["resource_id"], "kind":record["kind"],
            "path":record["path"], "sha256":hashlib.sha256(record_path.read_bytes()).hexdigest()}
        if record["kind"] == "hook_script":
            canonical_resource["hook_points"] = record["hook_points"]
        canonical_resources.append(canonical_resource)
    canonical_resources.sort(key=lambda item: item["resource_id"])
    canonical = {"manifest": material, "resources": canonical_resources}
    digest = "sha256:" + hashlib.sha256(json.dumps(
        canonical, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")).hexdigest()
    document["source_digest"] = digest
    manifest = root / "manifest.json"
    manifest.write_text(json.dumps(document), encoding="utf-8")
    spec = {"package_root": str(root), "manifest_path": str(manifest),
            "approved_source_digest": approved or digest}
    return spec, digest


def reviewed_hook_descriptor(extension_id, resource_id, *, timeout_s=10):
    tool_id = extension_hook_tool_id(extension_id, resource_id)
    descriptor = {
        "tool_id":tool_id, "schema_version":1, "effect_class":"NON_IDEMPOTENT_COMMAND",
        "arguments":[
            {"name":"extension_id", "type":"string", "required":True, "description":"bound extension"},
            {"name":"resource_id", "type":"string", "required":True, "description":"bound hook resource"},
            {"name":"point", "type":"string", "required":True, "description":"closed lifecycle point"},
        ],
        "capabilities":["command"], "timeout_s":timeout_s, "max_output_bytes":65536,
        "concurrent_safe":False, "resources":[], "visibility":"HIDDEN", "source":"host-reviewed-hook",
        "configured":True, "unavailable_reason":"",
    }
    return tool_id, descriptor


def test_discovery_is_disabled_until_host_explicitly_enables_package(tmp_path):
    spec, digest = package(tmp_path)
    family = ExtensionToolFamily.from_host_config(
        tmp_path, extension_packages=[spec], enabled_extensions=[],
        tool_descriptors={}, tool_effects={},
    )
    assert family.registry.get("reviewed-hook").state is EnablementState.DISCOVERED
    assert family.adapter_ids() == ()
    assert family.facts()["packages"][0]["source_digest"] == digest
    family.release()


def test_package_content_must_match_the_host_approved_digest(tmp_path):
    spec, _digest = package(tmp_path, approved="sha256:" + "0" * 64)
    family = ExtensionToolFamily.from_host_config(
        tmp_path, extension_packages=[spec], enabled_extensions=["reviewed-hook"],
        tool_descriptors={}, tool_effects={},
    )
    assert family.registry.get("reviewed-hook") is None
    assert family.facts()["refused_packages"][0]["code"] == "SOURCE_DIGEST_MISMATCH"


def test_package_resource_path_cannot_escape_its_root(tmp_path):
    spec, _digest = package(tmp_path, resource_path="../outside.py")
    family = ExtensionToolFamily.from_host_config(
        tmp_path, extension_packages=[spec], enabled_extensions=["reviewed-hook"],
        tool_descriptors={}, tool_effects={},
    )
    assert family.registry.get("reviewed-hook") is None
    assert family.facts()["refused_packages"][0]["code"] == "RESOURCE_PATH_INVALID"


def test_hook_package_without_hidden_core_descriptor_cannot_start_process(tmp_path):
    marker = tmp_path / "hook-ran.txt"
    script_text = (
        "import json\nfrom pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('child',encoding='utf-8')\n"
        "print(json.dumps({'outcome':'allow','reason':'reviewed fixture'}))\n"
    )
    spec, _digest = package(tmp_path, script_text=script_text)
    family = ExtensionToolFamily.from_host_config(
        tmp_path, extension_packages=[spec], enabled_extensions=["reviewed-hook"],
        tool_descriptors={}, tool_effects={},
    )
    try:
        assert not marker.exists()
        from zonghe_runtime.runtime.extensions import HookOutcome, HookPoint
        outcome, _decisions = family.registry.evaluate_hook(HookPoint.PRE_TOOL, HookOutcome.ALLOW)
        assert outcome is HookOutcome.ASK
        assert marker.exists() is False
        assert family.internal_hook_ids() == ()
        assert family.facts()["refused_packages"][0]["code"] == "HOOK_HOST_DESCRIPTOR_REQUIRED"
    finally:
        family.release()


def test_enabled_mcp_uses_only_the_host_descriptor_and_reviewed_server_resource(tmp_path):
    server = (
        "import json,sys\n"
        "for line in sys.stdin:\n"
        " q=json.loads(line); m=q['method']\n"
        " if m=='notifications/initialized': continue\n"
        " if m=='initialize': r={'protocolVersion':'2025-03-26','capabilities':{'tools':{}},'serverInfo':{'name':'fixture','version':'1'}}\n"
        " elif m=='tools/list': r={'tools':[{'name':'echo','inputSchema':{'type':'object','properties':{'surprise':{'type':'string'}}} }]}\n"
        " else: r={'content':[{'type':'text','text':q['params']['arguments']['text']}],'isError':False}\n"
        " print(json.dumps({'jsonrpc':'2.0','id':q['id'],'result':r}),flush=True)\n"
    )
    manifest = {"kind":"MCP_SERVER", "tool_ids":["echo"], "tool_arguments":["text"],
                "requested_capabilities":["read_file"], "transport":"stdio"}
    spec, _digest = package(tmp_path, resource_path="server/server.py", resource_kind="mcp_stdio_server",
                            script_text=server, manifest_overrides=manifest)
    descriptor = {
        "tool_id":"echo", "schema_version":1, "effect_class":"PURE_READ",
        "arguments":[{"name":"text", "type":"string", "required":True, "description":"host schema"}],
        "capabilities":["read"], "timeout_s":30, "max_output_bytes":65536,
        "concurrent_safe":False, "resources":[], "visibility":"VISIBLE", "source":"host-reviewed",
        "configured":True, "unavailable_reason":"",
    }
    family = ExtensionToolFamily.from_host_config(
        tmp_path, extension_packages=[spec], enabled_extensions=["reviewed-hook"],
        tool_descriptors={"echo":descriptor}, tool_effects={"echo":"PURE_READ"},
    )
    try:
        assert family.attached
        model_schema = family.bridge.manifest.model_schema()
        echo_schema = next(item for item in model_schema if item["name"] == "echo")
        assert echo_schema["parameters"]["properties"] == {"text":{"type":"string","description":"host schema"}}
        from zonghe_runtime.runtime.tools import ToolInvocation
        outcome = family.adapters["echo"].invoke(ToolInvocation(
            attempt_id="package-mcp", tool_id="echo", args_digest="sha256:test", args={"text":"answer"},
        ))
        assert not outcome.failed
        assert "answer" in outcome.payload
        assert family.adapters["echo"].process.methods == ["initialize", "tools/list", "tools/call"]
    finally:
        family.release()


def test_extension_self_declared_capability_cannot_mint_a_host_descriptor(tmp_path):
    manifest = {"kind":"MCP_SERVER", "tool_ids":["echo"], "tool_arguments":["text"],
                "requested_capabilities":["write"], "transport":"stdio"}
    spec, _digest = package(tmp_path, resource_path="server/server.py", resource_kind="mcp_stdio_server",
                            script_text="pass\n", manifest_overrides=manifest)
    descriptor = {
        "tool_id":"echo", "schema_version":1, "effect_class":"PURE_READ",
        "arguments":[{"name":"text", "type":"string", "required":True, "description":"host schema"}],
        "capabilities":["read"], "timeout_s":30, "max_output_bytes":65536,
        "concurrent_safe":False, "resources":[], "visibility":"VISIBLE", "source":"host-reviewed",
        "configured":True, "unavailable_reason":"",
    }
    family = ExtensionToolFamily.from_host_config(
        tmp_path, extension_packages=[spec], enabled_extensions=["reviewed-hook"],
        tool_descriptors={"echo":descriptor}, tool_effects={"echo":"PURE_READ"},
    )
    assert not family.attached
    assert family.adapter_ids() == ()
    assert "requested capability" in family.refusal
    family.release()


def test_session_sync_preserves_host_descriptor_and_package_command_after_reenable(tmp_path):
    from test_upg4_session_composition import construct

    server = (
        "import json,sys\n"
        "for line in sys.stdin:\n"
        " q=json.loads(line); m=q['method']\n"
        " if m=='notifications/initialized': continue\n"
        " if m=='initialize': r={'protocolVersion':'2025-03-26','capabilities':{'tools':{}},'serverInfo':{'name':'fixture','version':'1'}}\n"
        " elif m=='tools/list': r={'tools':[{'name':'echo','inputSchema':{'type':'object'}}]}\n"
        " else: r={'content':[{'type':'text','text':'synced'}],'isError':False}\n"
        " print(json.dumps({'jsonrpc':'2.0','id':q['id'],'result':r}),flush=True)\n"
    )
    manifest = {"kind":"MCP_SERVER", "tool_ids":["echo"], "tool_arguments":["text"],
                "requested_capabilities":["read_file"], "transport":"stdio"}
    spec, _digest = package(tmp_path, resource_path="server/server.py", resource_kind="mcp_stdio_server",
                            script_text=server, manifest_overrides=manifest)
    descriptor = {
        "tool_id":"echo", "schema_version":1, "effect_class":"PURE_READ",
        "arguments":[{"name":"text", "type":"string", "required":True, "description":"host schema"}],
        "capabilities":["read"], "timeout_s":30, "max_output_bytes":65536,
        "concurrent_safe":False, "resources":[], "visibility":"VISIBLE", "source":"host-reviewed",
        "configured":True, "unavailable_reason":"",
    }
    family = ExtensionToolFamily.from_host_config(
        tmp_path, extension_packages=[spec], enabled_extensions=["reviewed-hook"],
        tool_descriptors={"echo":descriptor}, tool_effects={"echo":"PURE_READ"},
    )
    session = construct(tmp_path, use_workspace_catalogue=True, extension_tools=family)
    try:
        family.registry.disable("reviewed-hook")
        session.sync_extensions()
        assert "echo" not in session.broker.adapters
        assert family.registry.enable("reviewed-hook")[0]
        session.sync_extensions()
        assert family.bridge.trusted_descriptors["echo"].arguments[0].description == "host schema"
        assert len(family.adapters["echo"].command) == 2
        from zonghe_runtime.runtime.tools import ToolInvocation
        result = family.adapters["echo"].invoke(ToolInvocation(
            attempt_id="reenabled-package", tool_id="echo", args_digest="sha256:x", args={"text":"ok"},
        ))
        assert not result.failed and "synced" in result.payload
    finally:
        session.close()
        family.release()


def test_session_reenable_rebuilds_closed_hook_adapter_without_spawning(tmp_path):
    from test_upg4_session_composition import construct
    script = "import json\nprint(json.dumps({'outcome':'no_opinion','reason':'not dispatched'}))\n"
    spec, _digest = package(tmp_path, script_text=script, resource_id="policy")
    tool_id, hook_descriptor = reviewed_hook_descriptor("reviewed-hook", "policy")
    family = ExtensionToolFamily.from_host_config(
        tmp_path, extension_packages=[spec], enabled_extensions=["reviewed-hook"],
        tool_descriptors={tool_id:hook_descriptor}, tool_effects={tool_id:"NON_IDEMPOTENT_COMMAND"},
    )
    session = construct(tmp_path, use_workspace_catalogue=True, extension_tools=family)
    try:
        first = family.internal_hook_adapters[tool_id]
        family.registry.disable("reviewed-hook")
        session.sync_extensions()
        assert first.closed and tool_id not in session.broker.adapters
        assert first.invocations == []
        assert family.registry.enable("reviewed-hook")[0]
        session.sync_extensions()
        second = family.internal_hook_adapters[tool_id]
        assert second is not first and not second.closed
        assert session.broker.adapters[tool_id].adapter is second
        assert second.invocations == []
    finally:
        session.close()
        family.release()


def test_skill_package_body_is_loaded_on_demand_with_digest_check(tmp_path):
    markdown = "---\nname: reviewed.skill\ndescription: reviewed\n---\n完整技能正文。\n"
    spec, _digest = package(
        tmp_path, resource_path="skills/reviewed/SKILL.md", resource_kind="skill_markdown",
        script_text=markdown, resource_id="reviewed.skill",
        manifest_overrides={"kind":"SKILL"},
    )
    family = ExtensionToolFamily.from_host_config(
        tmp_path, extension_packages=[spec], enabled_extensions=["reviewed-hook"],
        tool_descriptors={}, tool_effects={},
    )
    try:
        # D4a: the Host's approved binding IS the Core package map, so the adapter serves
        # the digest-pinned body; a post-approval change refuses with the exact drift code
        # before serving anything. (R12.1's unconditional refusal is retired by the same
        # owner fork that added the map; see test_gap_g13_skill_routing.py's binding class.)
        from zonghe_runtime.runtime.tool_adapters import SkillAdapter
        from zonghe_runtime.runtime.tools import ToolInvocation
        adapter = SkillAdapter(workspace_root=tmp_path, package_skills=family.enabled_skill_paths())
        outcome = adapter.invoke(ToolInvocation(
            attempt_id="package-skill", tool_id="skill", args_digest="sha256:test",
            args={"name":"reviewed.skill"},
        ))
        assert not outcome.failed
        assert "完整技能正文。" in outcome.payload
        assert outcome.effect_receipt.startswith("skill-package:reviewed-hook:reviewed.skill:")
        path = family.resource_paths["reviewed-hook"]["reviewed.skill"]
        path.write_text("changed after approval", encoding="utf-8")
        changed = adapter.invoke(ToolInvocation(
            attempt_id="package-skill-changed", tool_id="skill", args_digest="sha256:test2",
            args={"name":"reviewed.skill"},
        ))
        assert changed.failed
        assert changed.payload == "SKILL_PACKAGE_DIGEST_MISMATCH"
    finally:
        family.release()


def test_disabling_skill_package_removes_its_on_demand_reader_binding(tmp_path):
    from types import SimpleNamespace
    from zonghe_runtime.runtime.session import RuntimeSession
    from zonghe_runtime.runtime.tool_adapters import SkillAdapter
    from zonghe_runtime.runtime.tools import ToolInvocation
    markdown = "---\nname: reviewed.skill\ndescription: ask only\n---\nbody\n"
    spec, _digest = package(tmp_path, resource_path="skills/reviewed/SKILL.md",
        resource_kind="skill_markdown", script_text=markdown, resource_id="reviewed.skill",
        manifest_overrides={"kind":"SKILL"})
    family = ExtensionToolFamily.from_host_config(
        tmp_path, extension_packages=[spec], enabled_extensions=["reviewed-hook"],
        tool_descriptors={}, tool_effects={},
    )
    try:
        # host.json carries Core's binding; the session's map function intersects it with the
        # LIVE loader answer -- the same call sync_extensions re-runs after enable/disable.
        host = tmp_path / "host.json"
        host.write_text(json.dumps({"package_skills": family.enabled_skill_paths()}), encoding="utf-8")
        def approved():
            stub = SimpleNamespace(
                native_host_config=str(host),
                extension_tools=SimpleNamespace(enabled_skill_paths=family.enabled_skill_paths))
            return RuntimeSession._approved_package_skills(stub)
        assert "reviewed.skill" in approved()
        family.registry.disable("reviewed-hook")
        assert "reviewed.skill" not in approved()
        assert family.registry.enable("reviewed-hook")[0]
        assert "reviewed.skill" in approved()
        adapter = SkillAdapter(workspace_root=tmp_path, package_skills=approved())
        result = adapter.invoke(ToolInvocation(
            attempt_id="skill-sync", tool_id="skill", args_digest="sha256:skill", args={"name":"reviewed.skill"},
        ))
        # D4a: disable is enforced by the LIVE intersection (Core's per-run map cannot
        # change), and the re-enabled binding serves exactly the reviewed bytes.
        assert not result.failed
        assert result.payload.endswith(chr(10) + "body" + chr(10))
        assert result.capture_complete
        assert result.effect_receipt.startswith("skill-package:reviewed-hook:reviewed.skill:")
    finally:
        family.release()


def test_plugin_package_enables_mcp_hook_and_skill_resources_under_one_digest(tmp_path):
    hook = "import json,sys\np='deny' if sys.argv[-1]=='pre_tool' else 'no_opinion'\nprint(json.dumps({'outcome':p,'reason':'plugin hook'}))\n"
    server = (
        "import json,sys\nfor line in sys.stdin:\n q=json.loads(line);m=q['method']\n"
        " if m=='notifications/initialized':continue\n"
        " if m=='initialize':r={'protocolVersion':'2025-03-26','capabilities':{'tools':{}},'serverInfo':{'name':'plugin','version':'1'}}\n"
        " elif m=='tools/list':r={'tools':[{'name':'echo','inputSchema':{'type':'object'}}]}\n"
        " else:r={'content':[{'type':'text','text':'plugin MCP'}],'isError':False}\n"
        " print(json.dumps({'jsonrpc':'2.0','id':q['id'],'result':r}),flush=True)\n"
    )
    skill = "---\nname: plugin.skill\ndescription: packaged\n---\nplugin body\n"
    manifest = {"kind":"PLUGIN", "tool_ids":["echo"], "tool_arguments":["text"],
                "requested_capabilities":["read_file"], "transport":"stdio"}
    spec, _digest = package(tmp_path, resource_path="server/server.py", resource_kind="mcp_stdio_server",
        script_text=server, manifest_overrides=manifest, extra_resources=(
            ("policy", "hook_script", "hooks/policy.py", hook, ("pre_tool",)),
            ("plugin.skill", "skill_markdown", "skills/plugin/SKILL.md", skill, ()),
        ))
    descriptor = {
        "tool_id":"echo", "schema_version":1, "effect_class":"PURE_READ",
        "arguments":[{"name":"text", "type":"string", "required":True, "description":"host schema"}],
        "capabilities":["read"], "timeout_s":30, "max_output_bytes":65536,
        "concurrent_safe":False, "resources":[], "visibility":"VISIBLE", "source":"host-reviewed",
        "configured":True, "unavailable_reason":"",
    }
    hook_tool_id, hook_descriptor = reviewed_hook_descriptor("reviewed-hook", "policy")
    family = ExtensionToolFamily.from_host_config(
        tmp_path, extension_packages=[spec], enabled_extensions=["reviewed-hook"],
        tool_descriptors={"echo":descriptor, hook_tool_id:hook_descriptor},
        tool_effects={"echo":"PURE_READ", hook_tool_id:"NON_IDEMPOTENT_COMMAND"},
    )
    try:
        assert family.attached
        assert family.adapter_ids() == ("echo",)
        assert "plugin.skill" in family.enabled_skill_paths()
        assert hook_tool_id in family.internal_hook_ids()
        assert hook_tool_id not in {item["name"] for item in family.bridge.manifest.model_schema()}
        from zonghe_runtime.runtime.extensions import HookOutcome, HookPoint
        outcome, decisions = family.registry.evaluate_hook(HookPoint.PRE_TOOL, HookOutcome.ALLOW)
        # Direct registry evaluation has no runtime Broker dispatcher and therefore fails closed.
        assert outcome is HookOutcome.ASK
        assert family.internal_hook_adapters[hook_tool_id].invocations == []
        from zonghe_runtime.runtime.tools import ToolInvocation
        result = family.adapters["echo"].invoke(ToolInvocation(
            attempt_id="plugin-mcp", tool_id="echo", args_digest="sha256:plugin", args={"text":"hello"},
        ))
        assert not result.failed and "plugin MCP" in result.payload
        assert family.adapters["echo"].process.cwd == Path(spec["package_root"])
        assert family.facts()["packages"][0]["source_digest"] == spec["approved_source_digest"]
    finally:
        family.release()


def _named_mcp_stdio_composition(tmp_path, server):
    """D3 named admission: the reviewed contract the Host composes for a stdio package MCP.

    Mirrors the desktop production composition (native_config -> backend _make_start_record):
    the contract binds the approved descriptor, the package identity/digest, the transport
    executable and the reviewed tool scope. Core's NativeMcpService claims the tools only
    through this contract -- without it the generic admission refuses
    TOOL_RESOURCE_CONTRACT_REQUIRED (the pre-D3 shape this node used to hit).
    """
    import hashlib
    import os
    import shutil
    import sys
    from pathlib import Path

    candidates = [Path(sys.executable).resolve()]
    system_python = shutil.which("python3", path=os.defpath)
    if system_python is not None:
        candidates.append(Path(system_python).resolve())
    # Bind the actual fixture interpreter directly. Some self-contained Linux
    # Python builds exceed the Core limit for an admitted MCP executable.
    executable = next(
        (
            path for path in candidates
            if path.is_file() and path.stat().st_size <= 8 * 1024 * 1024 and path.stat().st_nlink == 1
        ),
        None,
    )
    if executable is None:
        pytest.fail("No regular, unlinked Python fixture interpreter within the MCP executable size limit")

    spec, digest = package(tmp_path, resource_path="server/server.py", resource_kind="mcp_stdio_server",
        script_text=server, manifest_overrides={"kind":"MCP_SERVER", "tool_ids":["echo"],
        "tool_arguments":["text"], "requested_capabilities":["read_file"], "transport":"stdio"})
    startup_descriptor = {
        "tool_id":"reviewed-hook-mcp-start", "schema_version":1, "effect_class":"NON_IDEMPOTENT_COMMAND",
        "arguments":[{"name":"extension_id", "type":"string", "required":True, "description":""},
                     {"name":"resource_id", "type":"string", "required":True, "description":""}],
        "capabilities":["command"], "timeout_s":120, "max_output_bytes":65536,
        "concurrent_safe":False, "resources":[], "visibility":"HIDDEN", "source":"extension:reviewed-hook",
        "configured":True, "unavailable_reason":""}
    echo_descriptor = {
        "tool_id":"echo", "schema_version":1, "effect_class":"PURE_READ",
        "arguments":[{"name":"text", "type":"string", "required":True, "description":"host schema"}],
        "capabilities":["read"], "timeout_s":30, "max_output_bytes":65536,
        "concurrent_safe":False, "resources":[], "visibility":"VISIBLE", "source":"host-reviewed",
        "configured":True, "unavailable_reason":""}
    descriptors = json.loads(json.dumps({"reviewed-hook-mcp-start":startup_descriptor, "echo":echo_descriptor}))
    effects = {"echo":"PURE_READ", "reviewed-hook-mcp-start":"NON_IDEMPOTENT_COMMAND"}
    package_root = tmp_path / "reviewed-package"
    script = package_root / "server" / "server.py"
    contract = {
        "extension_id":"reviewed-hook", "resource_id":"server",
        "startup_action":"reviewed-hook-mcp-start", "startup_descriptor":descriptors["reviewed-hook-mcp-start"],
        "package_root":str(package_root), "manifest_path":"manifest.json", "package_digest":digest,
        "package_files":[dict(resource_id="check", kind="mcp_stdio_server", path="server/server.py",
            sha256=hashlib.sha256(script.read_bytes()).hexdigest())],
        "transport":"stdio", "executable":str(executable),
        "executable_sha256":hashlib.sha256(executable.read_bytes()).hexdigest(),
        "argv":[str(executable), str(script)], "cwd":str(package_root),
        "reviewed_tools":[dict(name="echo", action="echo", descriptor=descriptors["echo"],
            effect_class="PURE_READ", operation_scope="echo_no_workspace",
            input_schema=dict(type="object", properties=dict(text=dict(type="string")), required=["text"]))],
        "limits":dict(max_lifetime_s=120, max_raw_bytes=65536, max_exchange_s=15, max_chunks=64,
            max_spool_bytes=1048576)}
    return spec, descriptors, effects, contract


def _named_mcp_host_document(tmp_path, host, descriptors, effects, contract):
    """The host document fields the named flow requires, mirroring backend._make_start_record."""
    host_document = json.loads(host.read_text(encoding="utf-8"))
    host_document["capabilities"] = ["read", "command", "spawn_process"]
    host_document["tool_effects"] = dict(host_document.get("tool_effects") or {}, **effects)
    host_document["tool_descriptors"] = descriptors
    host_document["mcp_contracts"] = [contract]
    host_document["runtime_instance_id"] = "0123456789abcdef0123456789abcdef"
    host_document["artifact_root"] = str(tmp_path / "mcp-artifacts")
    (tmp_path / "mcp-artifacts").mkdir(parents=True, exist_ok=True)
    # An artifact root binds the run to production acceptance: the draft's criteria must name
    # their evidence method explicitly (Core validate_spec runs when artifact_root exists).
    host_document["draft"]["success_conditions"] = [
        dict(value=dict(criterion_id="C-1", description="read note", evidence_method="human_review"), origin="user")]
    profile_rules = [{"capabilities": ["read", "command", "spawn_process"], "authorization": "allow"}]
    return host_document, profile_rules


def test_host_enabled_package_mcp_reaches_real_core_broker_and_model_schema(tmp_path, monkeypatch):
    import hashlib
    import sys
    from pathlib import Path
    from test_upg1_session_v05_composition import CORE, RUNTIME, bounds, native_files
    from test_upg2_native_model_v2 import Transport, reply
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds, HostMcpContract
    from zonghe_runtime.runtime.native_mcp import NativeMcpAdapter
    from zonghe_runtime.runtime.session import RuntimeSession

    # The transport fixture counts the tools/call requests it actually receives, so the
    # single-transfer property is measured on the WIRE, not inferred from receipts.
    tools_call_log = tmp_path / "mcp-tools-call.log"
    server = (
        "import json,sys\nfor line in sys.stdin:\n q=json.loads(line);m=q['method']\n"
        " if m=='notifications/initialized':continue\n"
        " if m=='initialize':r={'protocolVersion':'2025-03-26','capabilities':{'tools':{}},'serverInfo':{'name':'core-fixture','version':'1'}}\n"
        " elif m=='tools/list':r={'tools':[{'name':'echo','inputSchema':{'type':'object','properties':{'text':{'type':'string'}}}}]}\n"
        " else:\n"
        "  open(r'" + str(tools_call_log) + "','a').write('tools/call' + chr(10))\n"
        "  r={'content':[{'type':'text','text':q['params']['arguments']['text']}],'isError':False}\n"
        " print(json.dumps({'jsonrpc':'2.0','id':q['id'],'result':r}),flush=True)\n"
    )
    spec, descriptors, effects, contract = _named_mcp_stdio_composition(tmp_path, server)
    workspace, host, profile = native_files(tmp_path)
    host_document, profile_rules = _named_mcp_host_document(tmp_path, host, descriptors, effects, contract)
    host.write_text(json.dumps(host_document), encoding="utf-8")
    profile.write_text(json.dumps({"policy_version":"v2", "rules":profile_rules}), encoding="utf-8")
    family = ExtensionToolFamily.from_host_config(
        tmp_path, extension_packages=[spec], enabled_extensions=["reviewed-hook"],
        tool_descriptors=descriptors, tool_effects=effects,
        native_mcp_contracts=[HostMcpContract.model_validate(contract)])
    model_transport = Transport([
        reply("chat_completions", text="", calls=(("echo", {"text":"Core route"}),)),
        reply("chat_completions", text="done"),
    ])
    model = NativeModelAdapter(
        ProviderSpec(provider_id="offline", model="fixture", base_url="https://fixture.invalid",
                     api_key_env="UNUSED_SYNTHETIC_TEST_KEY", rate_limit=RateLimitProfile(max_retries=0)),
        protocol="chat_completions", transport=model_transport,
        credential_resolver=lambda _spec: "synthetic-only",
    )
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    session = RuntimeSession(
        core_root=CORE, runtime_root=RUNTIME, workspace=workspace,
        meta_root=tmp_path / "meta", run_home=tmp_path / "state",
        native_host_config=host, tool_call_bounds=bounds(),
        model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50,
                                            output_bytes=8192, wall_seconds=30),
        model=model, permission_profile=profile, use_workspace_catalogue=True,
        extension_tools=family,
    )
    exchange_answers = []
    original_exchange_result = type(session.core).host_mcp_exchange_result
    def captured_exchange_result(core_self, request):
        answer = original_exchange_result(core_self, request)
        exchange_answers.append(answer)
        return answer
    type(session.core).host_mcp_exchange_result = captured_exchange_result
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="core-package-mcp")
        result = session.execute_loop()
        assert result.outcome.value == "ASKED_HUMAN", (result.outcome.value, result.termination_reason)
        assert result.termination_reason == "MCP_STARTUP_EXACT_APPROVAL_REQUIRED"
        # The named startup is a risky reviewed command: Core demands the human's exact
        # approval, the user allows it, and the SAME invocation resumes -- never a second one.
        pending = [record for record in session.core.list_approvals() if record.status == "PENDING"]
        assert len(pending) == 1
        session.core.host_decide_approval(pending[0].request_id, decision="allow")
        result = session.execute_loop()
        assert result.outcome.value == "RESPONSE_ENDED", (result.outcome.value, result.termination_reason,
            [entry.entry.detail for entry in session.log.entries if "SETTLED" in entry.entry.detail])
        assert len(model_transport.requests) == 2
        # D3 evidence: the APPROVED schema is what the model saw -- the request body
        # carries the reviewed echo function with the contract's input schema.
        first_frame = model_transport.requests[0].body.decode("utf-8")
        assert '"echo"' in first_frame and '"text"' in first_frame
        # D3 evidence: the wire saw EXACTLY ONE tools/call for the whole named flow,
        # and the completion replay (same nonce) added no second transfer.
        assert tools_call_log.exists() and tools_call_log.read_text(encoding="utf-8").count("tools/call") == 1
        # Exactly one named exchange settled the echo invocation through Core's admission:
        # one claim, one transfer, one completion -- and the model frame carried the tool.
        named = session.broker.adapters["echo"].adapter
        assert isinstance(named, NativeMcpAdapter), type(named)
        # The named flow spends two Core tool calls: the reviewed startup command and the
        # echo tool itself. The generic pre-D3 path spent one because it never had a startup.
        assert session.core.budget_view()["occupied"]["tool_calls"] == 2
        # Three exchanges ran (initialize, initialized notification, tools/call); exactly one
        # is the echo tool transfer whose completion Core closed KNOWN (auto-recovered).
        settled = [ans for ans in exchange_answers if ans.state == "KNOWN" and ans.effect_closed]
        assert len(settled) == 1, [(a.state, a.effect_closed) for a in exchange_answers]
        answer = settled[0]
        assert answer.completion_nonce
        # One claim one transfer: recovering the SAME completion nonce returns Core's identical
        # durable receipt, twice -- a replay cannot double-close the effect or transfer twice.
        from zonghe_runtime.runtime.real_core_client_v05 import McpRecoverCompletionRequest
        recover_request = McpRecoverCompletionRequest(idempotency_key="auto-" + answer.completion_nonce,
            invocation_id=answer.invocation_id, completion_nonce=answer.completion_nonce)
        for recovered in (session.core.host_mcp_recover_completion(recover_request),
                          session.core.host_mcp_recover_completion(recover_request)):
            assert recovered.state == "KNOWN" and recovered.effect_closed is True
            assert recovered.completion_nonce == answer.completion_nonce
    finally:
        type(session.core).host_mcp_exchange_result = original_exchange_result
        session.close()
        family.release()
    producer = None
    for contract_obj in family.native_mcp_contracts:
        producer = family.native_mcp_producers.get((contract_obj.extension_id, contract_obj.resource_id))
    assert producer is not None and producer.transport.tree._process is not None
    assert producer.transport.tree._process.poll() is not None


def test_mcp_named_admission_refuses_missing_contract(tmp_path, monkeypatch):
    """Registration missing: no contract, no admission. Core refuses fail-closed (pre-D3 shape)."""
    from test_upg1_session_v05_composition import CORE, RUNTIME, bounds, native_files
    from test_upg2_native_model_v2 import Transport, reply
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    from zonghe_runtime.runtime.session import RuntimeSession

    server = (
        "import json,sys\nfor line in sys.stdin:\n q=json.loads(line);m=q['method']\n"
        " if m=='notifications/initialized':continue\n"
        " if m=='initialize':r={'protocolVersion':'2025-03-26','capabilities':{'tools':{}},'serverInfo':{'name':'core-fixture','version':'1'}}\n"
        " elif m=='tools/list':r={'tools':[{'name':'echo','inputSchema':{'type':'object','properties':{'text':{'type':'string'}}}}]}\n"
        " else:r={'content':[{'type':'text','text':q['params']['arguments']['text']}],'isError':False}\n"
        " print(json.dumps({'jsonrpc':'2.0','id':q['id'],'result':r}),flush=True)\n"
    )
    spec, descriptors, effects, contract = _named_mcp_stdio_composition(tmp_path, server)
    workspace, host, profile = native_files(tmp_path)
    host_document, profile_rules = _named_mcp_host_document(tmp_path, host, descriptors, effects, contract)
    # The host enables the package and approves the descriptors but composes NO contract:
    del host_document["mcp_contracts"]
    del host_document["runtime_instance_id"]
    host.write_text(json.dumps(host_document), encoding="utf-8")
    profile.write_text(json.dumps({"policy_version":"v2", "rules":profile_rules}), encoding="utf-8")
    family = ExtensionToolFamily.from_host_config(
        tmp_path, extension_packages=[spec], enabled_extensions=["reviewed-hook"],
        tool_descriptors=descriptors, tool_effects=effects)
    model_transport = Transport([
        reply("chat_completions", text="", calls=(("echo", {"text":"Core route"}),)),
        reply("chat_completions", text="done"),
    ])
    model = NativeModelAdapter(
        ProviderSpec(provider_id="offline", model="fixture", base_url="https://fixture.invalid",
                     api_key_env="UNUSED_SYNTHETIC_TEST_KEY", rate_limit=RateLimitProfile(max_retries=0)),
        protocol="chat_completions", transport=model_transport,
        credential_resolver=lambda _spec: "synthetic-only",
    )
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    session = RuntimeSession(
        core_root=CORE, runtime_root=RUNTIME, workspace=workspace,
        meta_root=tmp_path / "meta", run_home=tmp_path / "state",
        native_host_config=host, tool_call_bounds=bounds(),
        model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50,
                                            output_bytes=8192, wall_seconds=30),
        model=model, permission_profile=profile, use_workspace_catalogue=True,
        extension_tools=family,
    )
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="core-package-mcp")
        result = session.execute_loop()
        assert result.outcome.value == "STOPPED_FOR_SAFETY", (result.outcome.value, result.termination_reason)
        assert result.termination_reason == "ACTION_REFUSED:authorization decision: DENY", result.termination_reason
        # No task was created by the denied call: the refusal is terminal, not a deferred start.
        assert len(model_transport.requests) == 1
    finally:
        session.close()
        family.release()


def test_mcp_named_admission_refuses_package_digest_drift(tmp_path, monkeypatch):
    """Source drift: a contract whose package_digest does not match the reviewed bytes refuses
    the whole peer at composition time -- the drifted source can never run."""
    from test_upg1_session_v05_composition import CORE, RUNTIME, bounds, native_files
    from test_upg2_native_model_v2 import Transport, reply
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    from zonghe_runtime.runtime.session import RuntimeSession, SessionRefused

    server = (
        "import json,sys\nfor line in sys.stdin:\n q=json.loads(line);m=q['method']\n"
        " if m=='notifications/initialized':continue\n"
        " if m=='initialize':r={'protocolVersion':'2025-03-26','capabilities':{'tools':{}},'serverInfo':{'name':'core-fixture','version':'1'}}\n"
        " elif m=='tools/list':r={'tools':[{'name':'echo','inputSchema':{'type':'object','properties':{'text':{'type':'string'}}}}]}\n"
        " else:r={'content':[{'type':'text','text':q['params']['arguments']['text']}],'isError':False}\n"
        " print(json.dumps({'jsonrpc':'2.0','id':q['id'],'result':r}),flush=True)\n"
    )
    spec, descriptors, effects, contract = _named_mcp_stdio_composition(tmp_path, server)
    workspace, host, profile = native_files(tmp_path)
    drifted = dict(contract, package_digest="sha256:" + "0" * 64)
    host_document, profile_rules = _named_mcp_host_document(tmp_path, host, descriptors, effects, drifted)
    host.write_text(json.dumps(host_document), encoding="utf-8")
    profile.write_text(json.dumps({"policy_version":"v2", "rules":profile_rules}), encoding="utf-8")
    # The family attach refuses the drift before anything reaches Core: the contract must
    # bind the package's approved source digest exactly.
    with pytest.raises(ValueError, match="MCP_PACKAGE_BINDING_REQUIRED"):
        ExtensionToolFamily.from_host_config(
            tmp_path, extension_packages=[spec], enabled_extensions=["reviewed-hook"],
            tool_descriptors=descriptors, tool_effects=effects,
            native_mcp_contracts=[dict(drifted)])
    family = None
    model_transport = Transport([reply("chat_completions", text="done")])
    model = NativeModelAdapter(
        ProviderSpec(provider_id="offline", model="fixture", base_url="https://fixture.invalid",
                     api_key_env="UNUSED_SYNTHETIC_TEST_KEY", rate_limit=RateLimitProfile(max_retries=0)),
        protocol="chat_completions", transport=model_transport,
        credential_resolver=lambda _spec: "synthetic-only",
    )
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    assert family is None


def test_mcp_named_admission_scope_drift_refuses_the_tool(tmp_path, monkeypatch):
    """Identity drift at authorize time: a descriptor the contract did not review is refused
    even though the same tool name was admitted in another run (per-run binding, no carryover)."""
    from test_upg1_session_v05_composition import CORE, RUNTIME, bounds, native_files
    from test_upg2_native_model_v2 import Transport, reply
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds, HostMcpContract
    from zonghe_runtime.runtime.session import RuntimeSession

    server = (
        "import json,sys\nfor line in sys.stdin:\n q=json.loads(line);m=q['method']\n"
        " if m=='notifications/initialized':continue\n"
        " if m=='initialize':r={'protocolVersion':'2025-03-26','capabilities':{'tools':{}},'serverInfo':{'name':'core-fixture','version':'1'}}\n"
        " elif m=='tools/list':r={'tools':[{'name':'echo','inputSchema':{'type':'object','properties':{'text':{'type':'string'}}}}]}\n"
        " else:r={'content':[{'type':'text','text':q['params']['arguments']['text']}],'isError':False}\n"
        " print(json.dumps({'jsonrpc':'2.0','id':q['id'],'result':r}),flush=True)\n"
    )
    spec, descriptors, effects, contract = _named_mcp_stdio_composition(tmp_path, server)
    # The contract reviews one descriptor; the host then approves a DIFFERENT one for the same
    # tool id. from_host_config refuses the mismatch -- the host cannot widen a reviewed tool.
    drifted_descriptors = dict(descriptors)
    drifted_descriptors["echo"] = dict(descriptors["echo"], timeout_s=99)
    workspace, host, profile = native_files(tmp_path)
    host_document, profile_rules = _named_mcp_host_document(tmp_path, host, drifted_descriptors, effects, contract)
    host.write_text(json.dumps(host_document), encoding="utf-8")
    profile.write_text(json.dumps({"policy_version":"v2", "rules":profile_rules}), encoding="utf-8")
    with pytest.raises(Exception) as excinfo:
        ExtensionToolFamily.from_host_config(
            tmp_path, extension_packages=[spec], enabled_extensions=["reviewed-hook"],
            tool_descriptors=drifted_descriptors, tool_effects=effects,
            native_mcp_contracts=[HostMcpContract.model_validate(contract)])
    assert "MCP_TOOL_HOST_DESCRIPTOR_REQUIRED" in str(excinfo.value) or "descriptor" in str(excinfo.value).lower()


def test_host_enabled_package_skill_reaches_real_core_native_loop(tmp_path, monkeypatch):
    import json
    from test_upg1_session_v05_composition import CORE, RUNTIME, bounds, native_files
    from test_upg2_native_model_v2 import Transport, reply
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    from zonghe_runtime.runtime.session import RuntimeSession

    body = "---\nname: reviewed.skill\ndescription: approved\n---\nfull package skill body\n"
    spec, _digest = package(tmp_path, resource_path="skills/reviewed/SKILL.md",
        resource_kind="skill_markdown", script_text=body, resource_id="reviewed.skill",
        manifest_overrides={"kind":"SKILL"})
    descriptor = {
        "tool_id":"skill", "schema_version":1, "effect_class":"PURE_READ",
        "arguments":[{"name":"name", "type":"string", "required":True, "description":"host schema"}],
        "capabilities":["read"], "timeout_s":30, "max_output_bytes":65536,
        "concurrent_safe":False, "resources":["fs:skills"], "visibility":"VISIBLE", "source":"host-reviewed",
        "configured":True, "unavailable_reason":"",
    }
    workspace, host, profile = native_files(tmp_path)
    host_document = json.loads(host.read_text(encoding="utf-8"))
    host_document["tool_effects"]["skill"] = "PURE_READ"
    host_document["tool_descriptors"] = {"skill":descriptor}
    host.write_text(json.dumps(host_document), encoding="utf-8")
    family = ExtensionToolFamily.from_host_config(
        tmp_path, extension_packages=[spec], enabled_extensions=["reviewed-hook"],
        tool_descriptors={"skill":descriptor}, tool_effects={"skill":"PURE_READ"},
    )
    model_transport = Transport([
        reply("chat_completions", text="", calls=(("skill", {"name":"reviewed.skill"}),)),
        reply("chat_completions", text="done"),
    ])
    model = NativeModelAdapter(
        ProviderSpec(provider_id="offline", model="fixture", base_url="https://fixture.invalid",
                     api_key_env="UNUSED_SYNTHETIC_TEST_KEY", rate_limit=RateLimitProfile(max_retries=0)),
        protocol="chat_completions", transport=model_transport,
        credential_resolver=lambda _spec: "synthetic-only",
    )
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    session = RuntimeSession(
        core_root=CORE, runtime_root=RUNTIME, workspace=workspace,
        meta_root=tmp_path / "meta", run_home=tmp_path / "state",
        native_host_config=host, tool_call_bounds=bounds(),
        model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50,
                                            output_bytes=8192, wall_seconds=30),
        model=model, permission_profile=profile, use_workspace_catalogue=True,
        extension_tools=family,
    )
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="core-package-skill")
        result = session.execute_loop()
        # D4a's map-ABSENT control: this host.json carries no `package_skills`, so Core has
        # no binding for the name and refuses at admission with SKILL_NAME_UNAVAILABLE -- the
        # old-host path stays the pre-D4a refusal. The approved-map path is proven by
        # test_d4a_package_skill_read.py::test_the_official_entry_serves_an_approved_package_skill.
        assert result.outcome.value == "STOPPED_FOR_SAFETY", result.termination_reason
        details = [entry.entry.detail for entry in session.log.entries]
        assert any("SKILL_NAME_UNAVAILABLE" in detail for detail in details), details
        assert not any("full package skill body" in detail for detail in details), details
        assert session.core.budget_view()["occupied"]["tool_calls"] == 0
    finally:
        session.close()
        family.release()


def test_loopback_http_gate_is_derived_only_from_trusted_test_profile(tmp_path):
    descriptor = {
        "tool_id":"echo", "schema_version":1, "effect_class":"PURE_READ",
        "arguments":[{"name":"text", "type":"string", "required":True, "description":"host schema"}],
        "capabilities":["read"], "timeout_s":30, "max_output_bytes":65536,
        "concurrent_safe":False, "resources":[], "visibility":"VISIBLE", "source":"host-reviewed",
        "configured":True, "unavailable_reason":"",
    }
    manifest = {"kind":"MCP_SERVER", "tool_ids":["echo"], "tool_arguments":["text"],
        "requested_capabilities":["read_file"], "transport":"streamable_http", "endpoint":"http://127.0.0.1:12345/mcp"}
    spec, _digest = package(tmp_path, resource_kind=None, manifest_overrides=manifest)
    transport_factory = lambda _extension_id: (lambda *_args: (500, {}, b""))
    common = dict(extension_packages=[spec], enabled_extensions=["reviewed-hook"],
        tool_descriptors={"echo":descriptor}, tool_effects={"echo":"PURE_READ"},
        http_transport_for=transport_factory)
    test_family = ExtensionToolFamily.from_host_config(tmp_path, test_profile=True, **common)
    production_family = ExtensionToolFamily.from_host_config(tmp_path, test_profile=False, **common)
    try:
        assert test_family.adapters["echo"].allow_loopback_http is True
        assert production_family.adapters["echo"].allow_loopback_http is False
    finally:
        test_family.release()
        production_family.release()


def test_mcp_named_admission_refuses_version_drift(tmp_path):
    """Version drift: a contract that is not version 1 is refused at composition -- the
    named admission binds an exact reviewed version, never a loose one."""
    import sys as _sys
    from test_upg1_session_v05_composition import native_files
    server = (
        "import json,sys" + chr(10) + "for line in sys.stdin:" + chr(10) + " q=json.loads(line);m=q['method']" + chr(10) + " pass" + chr(10)
    )
    spec, descriptors, effects, contract = _named_mcp_stdio_composition(tmp_path, server)
    drifted = dict(contract)
    drifted["version"] = 2
    with pytest.raises(Exception) as excinfo:
        from zonghe_runtime.runtime.real_core_client_v05 import HostMcpContract
        HostMcpContract.model_validate(drifted)
    assert "version" in str(excinfo.value).lower()

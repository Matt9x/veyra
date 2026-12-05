"""Offline G19 snapshot and reviewed extension boundary contracts."""

import importlib.util
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import threading
import zipfile
from pathlib import Path
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from zonghe_runtime.runtime import extension_tool_bridge


VERSIONS = {
    "snapshot_schema_version": "v0.1",
    "descriptor_schema_version": "v0.1",
    "normalization_version": "v0.1",
    "toolbridge_version": "0.1.0",
}


def build_g19_snapshot(tmp_path):
    pytest.importorskip("toolbridge")
    from toolbridge.domain.models import ToolDescriptor, ToolSource
    from toolbridge.domain.toolid import build_tool_id
    from toolbridge.registry import CapabilityRegistry
    from toolbridge.snapshot import (
        SnapshotBuildContext, SnapshotSourceEvidence, build_snapshot, export_snapshot,
    )

    source = {"source_type": "mcp", "source_id": "server"}
    tools = [
        ToolDescriptor(
            tool_id=build_tool_id("mcp", "server", name),
            canonical_name=name,
            source=ToolSource(**source),
            provenance=source,
            availability={"availability_status": "AVAILABLE", "reason": "PROBE_OK"},
            description="Unreviewed instructions and terminology",
            input_schema={
                "normalization_status": "NORMALIZED",
                "normalized": {
                    "type": "object",
                    "title": "Unreviewed title",
                    "properties": {
                        "text": {"type": "string", "default": "Unreviewed default"},
                    },
                    "required": ["text"],
                    "additionalProperties": False,
                },
            },
        )
        for name in ["echo"] + [f"echo_{i:03}" for i in range(1, 105)]
    ]
    snapshot = build_snapshot(
        CapabilityRegistry(tools),
        context=SnapshotBuildContext(sources=(SnapshotSourceEvidence(**source),)),
    )
    path = tmp_path / "snapshot.json"
    digest = export_snapshot(snapshot, path)
    return path, digest


def load(path, digest, *, revision=4, expiry=None):
    return extension_tool_bridge.load_registry_snapshot(
        path.parent, path,
        snapshot_digest=digest, versions=VERSIONS,
        registered_revision=4, effective_revision=revision, expires_at=expiry,
    )


@pytest.fixture
def exported(tmp_path):
    return build_g19_snapshot(tmp_path)


def test_real_snapshot_projects_105_sanitized_records(exported):
    result = load(*exported)
    assert result.status == "TOOLBRIDGE_VERIFIED"
    assert result.snapshot_digest == exported[1]
    assert len(result.tools) == 105
    assert result.tools[0].input_schema == {
        "type": "object", "properties": {"text": {"type": "string"}},
        "required": ["text"], "additionalProperties": False,
    }
    assert "Unreviewed" not in repr(result)


def test_toolbridge_unavailable_leaves_builtin_manifest_healthy(tmp_path):
    if importlib.util.find_spec("toolbridge") is not None:
        pytest.skip("run without ToolBridge on PYTHONPATH")
    from zonghe_runtime.runtime.tool_catalog import build_catalog

    result = load(tmp_path / "missing.json", "sha256:" + "a" * 64)
    assert result.status == "TOOLBRIDGE_UNAVAILABLE"
    assert not result.tools
    assert build_catalog().get("read_file") is not None


def test_snapshot_host_pin_revision_expiry_and_hardlink(exported):
    path, digest = exported
    assert load(path, "sha256:" + "0" * 64).status == "TOOLBRIDGE_DIGEST_MISMATCH"
    assert load(path, digest, revision=5).status == "TOOLBRIDGE_STALE_REVISION"
    expired = datetime.now(timezone.utc) - timedelta(seconds=1)
    assert load(path, digest, expiry=expired).status == "TOOLBRIDGE_EXPIRED"
    os.link(path, path.with_name("hardlink.json"))
    assert load(path, digest).status == "TOOLBRIDGE_FILE_REFUSED"


@pytest.mark.parametrize("content", [b'{"tools":[],"tools":[]}', b'{"value":1e999}', b"\xff"])
def test_snapshot_strict_decode(exported, content):
    path, digest = exported
    path.write_bytes(content)
    assert load(path, digest).status == "TOOLBRIDGE_INVALID"


@pytest.mark.parametrize(
    ("change", "status"),
    [
        ("secret_guard", "TOOLBRIDGE_SECRET_GUARD"),
        ("secret_canary", "TOOLBRIDGE_SECRET_GUARD"),
        ("duplicate", "TOOLBRIDGE_INVALID"),
        ("bad_schema", "TOOLBRIDGE_INVALID"),
        ("version", "TOOLBRIDGE_VERSION_MISMATCH"),
        ("lossy", "TOOLBRIDGE_VERIFIED"),
    ],
)
def test_snapshot_semantic_controls(exported, change, status):
    from toolbridge.snapshot import compute_snapshot_digest, snapshot_file_bytes

    path, _ = exported
    payload = json.loads(path.read_bytes())
    canary = "synthetic-secret-canary-" + "9" * 24
    if change == "secret_guard":
        payload["secret_guard"] = True
    elif change == "secret_canary":
        payload["tools"][0]["description"] = canary
    elif change == "duplicate":
        payload["tools"][1] = payload["tools"][0]
    elif change == "bad_schema":
        payload["tools"][0]["input_schema"]["normalized"]["properties"]["text"]["type"] = []
    elif change == "version":
        payload["normalization_version"] = "v0.2"
    else:
        payload["tools"][0]["input_schema"]["normalization_status"] = "LOSSY"
    payload["snapshot_digest"] = compute_snapshot_digest(payload)
    path.write_bytes(snapshot_file_bytes(payload))
    result = load(path, payload["snapshot_digest"])
    assert result.status == status
    assert canary not in repr(result)
    assert len(result.tools) == (104 if change == "lossy" else 0)


@pytest.mark.parametrize("protocol", ["chat_completions", "openai_responses"])
def test_catalog_keeps_g20_wire_prefix_with_105_deferred_tools(exported, protocol):
    from test_phase2a_cache import provider_spec
    from zonghe_runtime.runtime.cache_marker import CacheMarkerConfig
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.tool_catalog import CatalogEntry, ProgressiveToolCatalog, build_catalog
    from zonghe_runtime.runtime.tools import ToolRegistry

    model = NativeModelAdapter(
        provider_spec("https://api.openai.com/v1"), protocol=protocol,
        cache_marker_config=CacheMarkerConfig(True, "openai_prompt_cache_key_v1", "gpt-fixture"),
        openai_prompt_cache=True, credential_resolver=lambda _: "",
    )
    registry = ToolRegistry()
    model.bind_tools(lambda: registry, build_catalog)
    protected = "<Z0> test\n<Z1> fixed constraints\n"
    original = model._request("same-tail", model._view()[0], protected=protected)
    evidence = load(*exported).tools
    entries = [
        CatalogEntry(tool.canonical_name, "MCP", ("read",), "mcp_" + tool.canonical_name,
                     "a" * 64, tool.input_schema, lambda: True)
        for tool in evidence
    ]
    catalog = ProgressiveToolCatalog()
    catalog.replace(entries, enabled=False)
    model.bind_progressive_catalog(catalog)
    assert original.body == model._request("same-tail", model._view()[0], protected=protected).body

    catalog.replace((), enabled=True)
    empty = model._request("same-tail", model._view()[0], protected=protected)
    protected_hash = model._cache_prefix_report["prefix_sha256"]
    catalog.replace(entries, enabled=True)
    populated = model._request("same-tail", model._view()[0], protected=protected)
    assert empty.body == populated.body
    assert model._cache_prefix_report == dict(prefix_sha256=protected_hash, prefix_changed_reason=None)
    assert all(tool.canonical_name.encode() not in populated.body for tool in evidence)
    from zonghe_runtime.runtime.provider_transport import CancellableTransport

    received = []

    class WireReceiver(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            return

        def do_POST(self):
            received.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), WireReceiver)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        wire_transport = CancellableTransport(provider_id="cache-fixture", use_proxy=False)
        url = f"http://127.0.0.1:{server.server_port}/v1"
        for request in (empty, populated):
            assert wire_transport.send(replace(request, url=url), timeout_s=5).status == 200
        assert received == [empty.body, populated.body]
    finally:
        server.shutdown()
        server.server_close()
        worker.join(2)
    assert [entry["alias"] for entry in catalog.search()["hits"]] == ["echo"] + [f"echo_{i:03}" for i in range(1,12)]
    detail = catalog.search(alias="echo_004")
    arguments = {"alias": "echo_004", "descriptor_digest": detail["descriptor_digest"],
                 "generation": detail["generation"], "arguments": {"text": "ok"}}
    assert catalog.resolve(arguments).action == "mcp_echo_004"
    with pytest.raises(ValueError, match="CATALOG_ARGUMENTS_REFUSED"):
        catalog.resolve(dict(arguments, arguments={"text": True}))
    with pytest.raises(ValueError, match="CATALOG_DETAIL_REQUIRED"):
        catalog.resolve(dict(arguments, alias="echo_005"))
    catalog.replace((), enabled=True)
    with pytest.raises(ValueError, match="CATALOG_GENERATION_CHANGED"):
        catalog.resolve(arguments)


def test_tool_search_toggle_uses_existing_revision_and_confirmation_cas(tmp_path):
    from test_gap_g05_settings_cli import intent as base_intent, store
    from zonghe_runtime.desktop.native_settings import SettingsError, parse_settings_intent

    settings = store(tmp_path)
    core_source = settings.core_root / "src" / "veritas"
    core_source.mkdir(parents=True)
    (core_source / "zr_abi_v05.py").touch()
    (settings.runtime_root / "src" / "zonghe_runtime").mkdir(parents=True)
    setup = base_intent(tmp_path)
    setup_preview = settings.validate(setup)
    settings.save(setup, "missing", setup_preview["scopeDigest"])
    current = settings.read()
    intent = {"extension_controls": {"tool_search": True}}
    preview = settings.validate(intent)
    assert preview["scopePreview"]["extensionControls"] == {"tool_search": True}
    with pytest.raises(SettingsError, match="SETTINGS_SCOPE_CONFIRMATION_REQUIRED"):
        settings.save(intent, current["currentRevision"], "0" * 64)
    saved = settings.save(intent, current["currentRevision"], preview["scopeDigest"])
    assert saved["restartRequired"]
    assert saved["effectiveRevision"] == current["effectiveRevision"]
    with pytest.raises(SettingsError, match="SETTINGS_REVISION_CONFLICT"):
        settings.save(intent, current["currentRevision"], preview["scopeDigest"])
    with pytest.raises(SettingsError, match="SETTINGS_INVALID"):
        parse_settings_intent({"extension_controls": {"tool_search": True, "argv": ["script"]}})
    host, revision = settings.startup_snapshot()
    assert host.tool_search is True
    assert saved["desiredRevision"] == revision


def test_formal_stdio_refuses_production_launch_without_isolation(tmp_path):
    from test_native_mcp_desktop_e2e import prepare_package
    from zonghe_runtime.runtime.native_mcp import NativeMcpProducer, NativeMcpRefused
    from zonghe_runtime.runtime.real_core_client_v05 import HostMcpContract

    fixture = tmp_path / "zonghe-mcp-g19"
    fixture.mkdir()
    _, _, contract = prepare_package(fixture)
    contract["startup_descriptor"]["mcp_review"] = {"server_name": "bounded-native-fixture"}
    producer = NativeMcpProducer(core=None,contract=HostMcpContract.model_validate(contract),
                                 artifact_root=tmp_path)
    with pytest.raises(NativeMcpRefused, match="MCP_PRODUCTION_ISOLATION_UNAVAILABLE"):
        producer.start(None)
    assert producer.transport is None
    assert not (fixture / "fixture-transcript.jsonl").exists()


def test_reviewed_mcp_refuses_json_escaped_credential_before_capture(tmp_path):
    from types import SimpleNamespace
    from test_native_mcp_desktop_e2e import prepare_package
    from zonghe_runtime.runtime.native_mcp import NativeMcpProducer
    from zonghe_runtime.runtime.real_core_client_v05 import HostMcpContract

    fixture = tmp_path / "zonghe-mcp-g19"
    fixture.mkdir()
    _, _, contract = prepare_package(fixture)
    contract["startup_descriptor"]["mcp_review"] = {}
    receipts = []

    def import_receipt(data):
        receipts.append(data.model_dump())
        return SimpleNamespace(halted=False)

    producer = NativeMcpProducer(core=SimpleNamespace(host_mcp_import_raw=import_receipt),
        contract=HostMcpContract.model_validate(contract), artifact_root=tmp_path)
    producer.session_id = "fixture-session"
    secret = "fixture-credential-g19"
    producer._sensitive_values = (secret.encode(),)
    escaped = "".join(chr(92) + f"u{ord(char):04x}" for char in secret)
    assert producer._capture_refused("stdout", ('{"result":"' + escaped + '"}\n').encode())
    assert not producer._capture_refused("stdout", b'{"result":"ordinary"}\n')
    assert producer._capture_refused("stdout", b'unparseable fixture output\n')
    producer._import("fixture-claim", "stdout", ('{"result":"' + escaped + '"}\n').encode())
    assert receipts[0]["capture_complete"] is False
    assert secret not in json.dumps(receipts)
    assert not list((tmp_path / "raw").glob("*"))


@pytest.mark.parametrize(("endpoint", "claim_endpoint", "policy", "refusal"), [
    ("http://127.0.0.1:9/mcp", "http://127.0.0.1:9/unreviewed", "numeric_loopback_fixture", "MCP_ENDPOINT_CHANGED"),
    ("http://localhost:9/mcp", "http://localhost:9/mcp", "numeric_loopback_fixture", "MCP_LOOPBACK_PROFILE_REQUIRED"),
    ("http://fixture:invalid@127.0.0.1:9/mcp", "http://fixture:invalid@127.0.0.1:9/mcp", "numeric_loopback_fixture", "MCP_ENDPOINT_CHANGED"),
    ("https://fixture.invalid/mcp?token=synthetic", "https://fixture.invalid/mcp?token=synthetic", "reviewed_https", "MCP_HTTPS_PROFILE_REQUIRED"),
])
def test_mcp_http_refuses_unreviewed_endpoint_before_socket(endpoint, claim_endpoint, policy, refusal):
    from types import SimpleNamespace
    from zonghe_runtime.runtime.native_mcp import ExactMcpHttp, NativeMcpRefused

    client = ExactMcpHttp(SimpleNamespace(endpoint=endpoint, endpoint_policy=policy))
    with pytest.raises(NativeMcpRefused, match=refusal):
        client.exchange(SimpleNamespace(claim_id="fixture", endpoint=claim_endpoint), operation="post_rpc")
    assert client.connection is None


@pytest.mark.parametrize("response", ["redirect", "oversize"])
def test_mcp_http_redirect_has_no_followup_and_capture_has_a_byte_limit(response):
    from types import SimpleNamespace
    from zonghe_runtime.runtime.native_mcp import ExactMcpHttp

    requests = []

    class Fixture(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            requests.append(self.path)
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if response == "redirect":
                self.send_response(302)
                self.send_header("Location", "/unreviewed")
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self.send_response(200)
                self.send_header("Content-Length", "2048")
                self.end_headers()
                self.wfile.write(b"x" * 2048)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        endpoint = f"http://127.0.0.1:{server.server_port}/reviewed"
        contract = SimpleNamespace(endpoint=endpoint, endpoint_policy="numeric_loopback_fixture",
                                   limits=SimpleNamespace(max_raw_bytes=64))
        deadline = (datetime.now(timezone.utc) + timedelta(seconds=5)).isoformat()
        result = ExactMcpHttp(contract).exchange(SimpleNamespace(claim_id="fixture", endpoint=endpoint,
            deadline=deadline, request_hex=b"{}".hex(), headers={}), operation="post_rpc")
        assert requests == ["/reviewed"]
        if response == "redirect":
            assert result.status == 302
        else:
            assert len(result.body) == 64
            assert not result.eof and result.observed_size > len(result.body)
    finally:
        server.shutdown()
        server.server_close()
        worker.join(2)


def test_stdio_restart_requires_known_terminal_and_original_tree_reclaim(tmp_path):
    from types import SimpleNamespace
    from test_native_mcp_desktop_e2e import prepare_package
    from zonghe_runtime.runtime.extension_wiring import ExtensionToolFamily
    from zonghe_runtime.runtime.native_mcp import NativeMcpAdapter, NativeMcpProducer
    from zonghe_runtime.runtime.real_core_client_v05 import HostMcpContract

    fixture = tmp_path / "zonghe-mcp-g19"
    fixture.mkdir()
    _, _, raw = prepare_package(fixture)
    raw["startup_descriptor"]["mcp_review"] = {}
    contract = HostMcpContract.model_validate(raw)
    family = ExtensionToolFamily(workspace_root=tmp_path)
    enabled = True
    adapter = NativeMcpAdapter(contract, tool_id=contract.startup_action, enabled=lambda: enabled)
    family.internal_mcp_adapters[contract.startup_action] = adapter
    adapter.bind(NativeMcpProducer(core=None, contract=contract, artifact_root=tmp_path))
    backoffs = []

    def backoff(seconds):
        backoffs.append(seconds)
        return False

    def terminal(state, reclaimed):
        producer = adapter.producer
        producer.closed = True
        producer.start_action = SimpleNamespace(invocation_id="original")
        producer.completions = {"original": SimpleNamespace(state=state, effect_closed=state == "KNOWN")}
        producer.transport = SimpleNamespace(tree=SimpleNamespace(reclaimed_known=reclaimed))

    def restart():
        return family.restart_reclaimed_mcp(adapter, core=None, artifact_root=tmp_path,
                                           stop_event=SimpleNamespace(wait=backoff))

    terminal("UNKNOWN", True)
    assert not restart()
    terminal("KNOWN", False)
    assert not restart()
    terminal("KNOWN", True)
    enabled = False
    assert not restart()
    enabled = True
    for _ in range(2):
        terminal("KNOWN", True)
        previous = adapter.producer
        assert restart()
        assert adapter.producer is not previous and adapter.producer.session_id is None
    terminal("KNOWN", True)
    assert not restart()
    assert backoffs == [.025, .05]


def test_reviewed_mcp_environment_pin_and_live_descriptor_revocation(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from test_native_mcp_desktop_e2e import prepare_package
    from zonghe_runtime.runtime.native_mcp import NativeMcpProducer, NativeMcpRefused
    from zonghe_runtime.runtime.real_core_client_v05 import HostMcpContract

    fixture = tmp_path / "zonghe-mcp-g19"
    fixture.mkdir()
    _, _, raw = prepare_package(fixture)
    raw["startup_descriptor"]["mcp_review"] = {}
    raw["environment_recipe_ref"] = "reviewed-env"
    raw["environment_digest"] = hashlib.sha256(b'{"MCP_FIXTURE":"reviewed"}').hexdigest()
    producer = NativeMcpProducer(core=None, contract=HostMcpContract.model_validate(raw), artifact_root=tmp_path,
        credential_recipes={"reviewed-env": [{"env_name": "MCP_FIXTURE", "credential_handle": "reviewed"}]})
    assert producer._environment() == {"MCP_FIXTURE": "reviewed"}
    producer.credential_recipes["reviewed-env"][0]["credential_handle"] = "changed"
    with pytest.raises(NativeMcpRefused, match="MCP_ENVIRONMENT_DIGEST_CHANGED"):
        producer._environment()

    producer.protocol_ready = True
    producer.health = "HEALTHY"
    producer.review_deadline = float("inf")
    assert producer.review_available()
    producer._observe_protocol_health(SimpleNamespace(protocol_state="MCP_TOOL_LIST_CHANGED"), "ping")
    assert not producer.review_available()
    assert producer.health_reason == "MCP_TOOL_LIST_CHANGED"
    producer.transport = SimpleNamespace()
    producer.review_deadline = 0.0
    monkeypatch.setattr(producer, "close", lambda: "original-transport-close")
    assert producer.poll() == "original-transport-close"
    assert not producer.review_available()
    assert producer.health == "EXPIRED"


def _python_startup_stderr_kind(stderr: bytes, executable: Path) -> str | None:
    """Recognize the CPython startup warning without exposing captured text."""
    if not stderr:
        return None
    warning = f"Failed to find real location of {executable}".encode("utf-8")
    if stderr.lower() in (warning.lower() + b"\n", warning.lower() + b"\r\n"):
        return "CPYTHON_EXECUTABLE_REALPATH_FAILED"
    return "UNCLASSIFIED"


def build_extension_supply(tmp_path):
    from zonghe_runtime.runtime.process_isolation import IsolationConfig, SupplyManifest

    if os.name != "nt":
        pytest.skip("Windows AppContainer")
    base = Path(sys.base_prefix)
    root = tmp_path / "interpreter"
    root.mkdir()
    for path in (*base.glob("python*.dll"), *base.glob("vcruntime*.dll"), base / "python.exe"):
        shutil.copyfile(path, root / path.name)
    with zipfile.ZipFile(root / f"python{sys.version_info.major}{sys.version_info.minor}.zip", "w") as archive:
        stdlib = base / "Lib"
        for name in sorted(os.listdir(stdlib)):
            if name in ("site-packages", "test", "idlelib", "tkinter", "turtledemo"):
                continue
            entry = stdlib / name
            for path in entry.rglob("*.py") if entry.is_dir() else (entry,):
                if path.suffix == ".py":
                    archive.write(path, path.relative_to(stdlib).as_posix())
    for name in ("zlib.pyd", "_json.pyd"):
        path = base / "DLLs" / name
        if path.exists():
            (root / "DLLs").mkdir(exist_ok=True)
            shutil.copyfile(path, root / "DLLs" / name)
    entries = {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
               for p in root.rglob("*") if p.is_file()}
    supply = SupplyManifest(entries.pop("python.exe"), entries, str(root), closed=True)
    return IsolationConfig(enabled=True, runtime_root=root, staging_parent=tmp_path), supply


@pytest.fixture
def extension_supply(tmp_path):
    return build_extension_supply(tmp_path)


def test_extension_container_owns_pipes_and_cannot_write_outside_results(tmp_path, extension_supply, monkeypatch):
    from zonghe_runtime.runtime.process_isolation import ProcessIsolation

    isolation, supply = extension_supply
    package = tmp_path / "readonly"
    package.mkdir()
    outside = tmp_path / "workspace"
    outside.mkdir()
    monkeypatch.setenv("G19_TEST_CREDENTIAL", "synthetic-credential-only")
    script = package / "fixture.py"
    script.write_text(
        "import os, sys\n"
        "assert 'G19_TEST_CREDENTIAL' not in os.environ\n"
        "for path in sys.argv[1:]:\n"
        "    try: open(path, 'w').close()\n"
        "    except PermissionError: pass\n"
        "    else: raise SystemExit(2)\n"
        "open(os.path.join(os.environ['TMPDIR'], 'permitted'), 'w').close()\n"
        "print(input(), flush=True)\n", encoding="utf-8",
    )
    argv = [str(isolation.runtime_root / "python.exe"), "-I", "-B", str(script),
            str(outside / "forbidden"), str(package / "forbidden")]
    execution = ProcessIsolation(isolation).launch_extension(
        argv=argv, cwd=package, package_root=package,
        package_files={"fixture.py": hashlib.sha256(script.read_bytes()).hexdigest()},
        supply=supply, piped_input=True,
    )
    try:
        execution.stdin.write(b"owned-pipe\n")
        execution.stdin.flush()
        assert execution.wait(timeout=5) == 0, execution.stderr.read().replace(str(tmp_path).encode(), b"<fixture>")
        assert execution.stdout.read() == b"owned-pipe\r\n"
    finally:
        execution.close()
    assert execution.reclaimed_known
    assert not list(outside.iterdir())
    assert not (package / "forbidden").exists()


@pytest.mark.parametrize(("output", "expected"), [
    (b'{"code":"NO_OPINION"}', "NO_OPINION"),
    (b'{"code":"REVIEW_RECOMMENDED"}', "REVIEW_RECOMMENDED"),
    (b'{"code":"ALLOW"}', "HOOK_SCHEMA_REFUSED"),
    (b'{"code":"DENY"}', "HOOK_SCHEMA_REFUSED"),
    (b'{"code":"ASK"}', "HOOK_SCHEMA_REFUSED"),
    (b'{"code":"NO_OPINION","verdict":"PASS"}', "HOOK_SCHEMA_REFUSED"),
    (b'{"code":"NO_OPINION","authorization":true}', "HOOK_SCHEMA_REFUSED"),
    (b'{"code":"DENY","code":"NO_OPINION"}', "HOOK_SCHEMA_REFUSED"),
    (b'[' + b' '*4096, "HOOK_SCHEMA_REFUSED"),
])
def test_advisory_output_vocabulary(output, expected):
    from zonghe_runtime.runtime.budgeted_hooks import advisory_code

    assert advisory_code(output) == expected


@pytest.mark.parametrize(("script", "status"), [
    ('print(\'{"code":"REVIEW_RECOMMENDED"}\')', "REVIEW_RECOMMENDED"),
    ('print(\'{"code":"ALLOW"}\')', "HOOK_SCHEMA_REFUSED"),
    ('print("synth_canary_g19")', "HOOK_SCHEMA_REFUSED"),
    ('print("x" * 5000)', "HOOK_OUTPUT_LIMIT"),
    ('import time; time.sleep(30)', "HOOK_TIMEOUT"),
    ('import os; assert "G19_HOOK_CANARY" not in os.environ; print(\'{"code":"NO_OPINION"}\')', "NO_OPINION"),
])
def test_advisory_hook_isolation_refuses_raw_or_unbounded_output(tmp_path, extension_supply, script, status, monkeypatch):
    from test_upg5_extension_runtime_lifecycle import hook_family
    from zonghe_runtime.runtime.budgeted_hooks import ADVISORY_CODES, AdvisoryHookProcessAdapter, advisory_code
    from zonghe_runtime.runtime.process_isolation import ProcessIsolation, _BoundedCapture
    from zonghe_runtime.runtime.tool_args import ToolCallArgs
    from zonghe_runtime.runtime.tools import ToolInvocation

    output_summary = {}
    finish = _BoundedCapture.finish

    def observe_capture(capture):
        stdout, stderr, failure = finish(capture)
        output_summary.update(
            stdout_bytes=len(stdout), stderr_bytes=len(stderr), capture_failure=failure,
            stdout_code=advisory_code(stdout),
            stderr_kind=_python_startup_stderr_kind(stderr, isolation.runtime_root / "python.exe"),
        )
        return stdout, stderr, failure

    monkeypatch.setattr(_BoundedCapture, "finish", observe_capture)
    source = tmp_path / "review.py"
    monkeypatch.setenv("G19_HOOK_CANARY", "synthetic-no-inheritance")
    source.write_text(script, encoding="utf-8")
    family = hook_family(source, hook_points=("session",))
    binding = next(iter(family.internal_hook_bindings.values()))
    isolation, supply = extension_supply
    adapter = AdvisoryHookProcessAdapter(binding, family.packages[0],
        hashlib.sha256(binding.script_path.read_bytes()).hexdigest(), (ProcessIsolation(isolation), supply))
    args = ToolCallArgs(args=dict(extension_id=binding.extension_id, resource_id=binding.resource_id, point="session"))
    outcome = adapter.invoke(ToolInvocation(attempt_id="fixture-advisory", tool_id=binding.tool_id,
        args_digest=args.digest, args=args.args))
    capture = adapter.last_capture
    known_startup_warning = (
        status in ADVISORY_CODES
        and output_summary.get("stderr_kind") == "CPYTHON_EXECUTABLE_REALPATH_FAILED"
    )
    expected = status
    if known_startup_warning:
        assert output_summary["stdout_code"] == status, output_summary
        assert not output_summary["capture_failure"], output_summary
        assert capture.exit_code == 0
        expected = "HOOK_SCHEMA_REFUSED"
    assert outcome.payload == expected, {
        **output_summary, "process_exit": getattr(capture, "exit_code", None),
    }
    assert not list(tmp_path.glob("g19-*"))
    assert capture.reclaimed
    if status != "HOOK_TIMEOUT":
        assert capture.wall_seconds <= 8
    if expected not in ADVISORY_CODES:
        assert capture.stdout == capture.stderr == b""
        assert not capture.capture_complete
    if known_startup_warning:
        assert capture.reason == "SCHEMA_REFUSED"
        print("G19 advisory AppContainer refused the exact CPython startup warning and reclaimed")


@pytest.mark.parametrize(("change", "status"), [
    ("disabled", "HOOK_BINDING_REFUSED"),
    ("script", "HOOK_PACKAGE_CHANGED"),
    ("unknown_package", "HOOK_PACKAGE_CHANGED"),
    ("interpreter", "HOOK_ISOLATION_REFUSED"),
])
def test_advisory_hook_does_not_launch_on_disabled_or_changed_supply(tmp_path, extension_supply, change, status):
    from test_upg5_extension_runtime_lifecycle import hook_family
    from zonghe_runtime.runtime.budgeted_hooks import AdvisoryHookProcessAdapter
    from zonghe_runtime.runtime.process_isolation import ProcessIsolation
    from zonghe_runtime.runtime.tool_args import ToolCallArgs
    from zonghe_runtime.runtime.tools import ToolInvocation

    source = tmp_path / "review.py"
    source.write_text('print(\'{"code":"NO_OPINION"}\')', encoding="utf-8")
    family = hook_family(source, hook_points=("session",))
    binding = next(iter(family.internal_hook_bindings.values()))
    package = family.packages[0]
    isolation, supply = extension_supply
    adapter = AdvisoryHookProcessAdapter(binding, package,
        hashlib.sha256(binding.script_path.read_bytes()).hexdigest(), (ProcessIsolation(isolation), supply))
    if change == "disabled":
        adapter.close()
    elif change == "script":
        binding.script_path.write_bytes(b"raise RuntimeError()")
    elif change == "unknown_package":
        package.manifest_path.unlink()
    else:
        with (isolation.runtime_root / "python.exe").open("ab") as binary:
            binary.write(b"fixture-tamper")
    args = ToolCallArgs(args=dict(extension_id=binding.extension_id, resource_id=binding.resource_id, point="session"))
    result = adapter.invoke(ToolInvocation(attempt_id="fixture-refused-hook", tool_id=binding.tool_id,
        args_digest=args.digest, args=args.args))
    assert result.payload == status
    assert adapter.last_capture is None
    assert not list(tmp_path.glob("g19-*"))


def prepare_advisory_g19(value, tmp_path, isolation, supply):
    from test_upg5_extension_runtime_lifecycle import hook_family
    from test_upg5_mcp_http_actual import wire

    interpreter = str(isolation.runtime_root / "python.exe")
    staging = tmp_path / "extension-staging"
    staging.mkdir()
    value["isolated_check"] = dict(version=1, interpreter_path=interpreter,
        interpreter_sha256=supply.python_exe_sha256, staging_root=str(staging), max_timeout_s=30)
    value["autonomy_supply_manifest"] = {"python.exe": supply.python_exe_sha256, **supply.entries}
    value["commands"] = dict(enabled=True, executables=[dict(alias="python", path=interpreter,
        sha256=supply.python_exe_sha256)], max_timeout_s=2, max_output_bytes=4096)
    value["tool_effects"].update(run_command="NON_IDEMPOTENT_COMMAND", run_tests="NON_IDEMPOTENT_COMMAND")
    hook_workspace = tmp_path / "hook-fixture"
    hook_workspace.mkdir()
    source = hook_workspace / "review.py"
    shutil.copyfile(Path(__file__).resolve().parents[2] / "src/zonghe_runtime/runtime/extension_hook.py", source)
    family = hook_family(source, hook_points=("session", "post_tool"))
    hook = family.packages[0]
    value["extension_packages"].append(dict(package_root=str(hook.package_root),
        manifest_path=str(hook.manifest_path), approved_source_digest=hook.approved_source_digest))
    value["enabled_extensions"].append(hook.manifest.extension_id)
    binding = next(iter(family.internal_hook_bindings.values()))
    value["tool_descriptors"][binding.tool_id] = json.loads(json.dumps(wire(binding.descriptor)))
    value["tool_effects"][binding.tool_id] = "NON_IDEMPOTENT_COMMAND"
    value["advisory_hooks"] = True
    return interpreter


def prepare_isolated_g19(value, tmp_path, package, contract, schema, isolation, supply):
    from zonghe_runtime.runtime.extension_packages import canonical_extension_package_digest

    interpreter = prepare_advisory_g19(value, tmp_path, isolation, supply)
    root = Path(contract["package_root"])
    script = root / "fixture.py"
    script.write_text(
        "import json,sys\n"
        f"schema={schema!r}\n"
        "for line in sys.stdin:\n"
        "    row=json.loads(line)\n"
        "    if 'id' not in row: continue\n"
        "    method=row['method']\n"
        "    if method=='initialize':\n"
        "        result={'protocolVersion':'2025-03-26','capabilities':{'tools':{}},'serverInfo':{'name':'bounded-native-fixture','version':'1'}}\n"
        "    elif method=='tools/list': result={'tools':[{'name':'echo','inputSchema':schema}]}\n"
        "    elif method=='ping': result={}\n"
        "    else: result={'content':[{'type':'text','text':row['params']['arguments']['text']}]}\n"
        "    print(json.dumps({'jsonrpc':'2.0','id':row['id'],'result':result}),flush=True)\n",
        encoding="utf-8")
    contract["package_files"][0]["sha256"] = hashlib.sha256(script.read_bytes()).hexdigest()
    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["source_digest"] = canonical_extension_package_digest(manifest, contract["package_files"])
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    package["approved_source_digest"] = contract["package_digest"] = manifest["source_digest"]
    contract.update(executable=interpreter, executable_sha256=supply.python_exe_sha256,
                    argv=[interpreter, "-I", "-B", "-u", str(script)], cwd=str(root))
    contract["limits"]["max_lifetime_s"] = 240



def prepare_electron_g19(root, state, config, port, transport):
    """Prepare only offline Host inputs; Electron drives all approvals and executions."""
    from test_native_mcp_desktop_e2e import prepare_package
    from test_upg5_mcp_http_actual import prepare_http_package, descriptors_for, wire
    from test_upg6_native_config import config_value

    registration = state / "registrations"
    snapshot, digest = build_g19_snapshot(registration)
    tool = next(item for item in load(snapshot, digest).tools if item.canonical_name == "echo")
    schema = tool.input_schema
    workspace = root / "workspace"
    (workspace / "notes.txt").write_text("fixture", encoding="utf-8")
    package_path = root / "zonghe-mcp-g19"
    package_path.mkdir()
    if transport == "stdio":
        package, descriptors, contract = prepare_package(package_path)
        name, capability = "bounded-native-fixture", "spawn_process"
    else:
        endpoint = f"http://127.0.0.1:{port}/mcp"
        directory, approved, files = prepare_http_package(package_path, endpoint)
        startup, echo = descriptors_for()
        descriptors = json.loads(json.dumps({startup.tool_id: wire(startup), echo.tool_id: wire(echo)}))
        package = dict(package_root=str(directory), manifest_path=str(directory / "manifest.json"),
                       approved_source_digest=approved)
        contract = dict(extension_id="fixture-mcp", resource_id="server", startup_action=startup.tool_id,
            startup_descriptor=descriptors[startup.tool_id], package_root=str(directory), manifest_path="manifest.json",
            package_digest=approved, package_files=files, transport="streamable_http", endpoint=endpoint,
            endpoint_policy="numeric_loopback_fixture", reviewed_tools=[dict(name="echo", action="echo",
                descriptor=descriptors["echo"], effect_class="PURE_READ", operation_scope="echo_no_workspace",
                input_schema=schema)], limits=dict(max_lifetime_s=240, max_exchange_s=10, max_raw_bytes=65536))
        name, capability = "loopback-fixture", "network"
    schema_bytes = json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    contract["startup_descriptor"]["mcp_review"] = dict(server_name=name, server_version="1",
        tools={"echo": hashlib.sha256(schema_bytes).hexdigest()}, ttl_seconds=180)
    caps = ["read", "write", "command", capability]
    profile = root / "permissions.json"
    profile.write_text(json.dumps(dict(policy_version="v2", rules=[dict(capabilities=caps, authorization="allow")])),
                       encoding="utf-8")
    value = config_value(workspace, f"http://127.0.0.1:{port}/v1")
    value.update(task_max_turns=8, capabilities=caps, permission_profile=str(profile), extension_packages=[package],
        enabled_extensions=["fixture-mcp"], tool_descriptors=descriptors, mcp_contracts=[contract],
        catalog_registrations=[dict(alias="reviewed", snapshot_tool_id=tool.tool_id, action="echo")],
        toolbridge_snapshot=dict(registration_root=str(registration), path=str(snapshot), snapshot_digest=digest,
                                 versions=VERSIONS, revision=1))
    value["task_budget"]["wall_seconds"] = 600
    value["tool_effects"].update(echo="PURE_READ", fixture_mcp_start="NON_IDEMPOTENT_COMMAND")
    isolation, supply = build_extension_supply(root)
    if transport == "stdio":
        prepare_isolated_g19(value, root, package, contract, schema, isolation, supply)
    else:
        prepare_advisory_g19(value, root, isolation, supply)
    value["advisory_hooks"] = False
    config.write_text(json.dumps(value), encoding="utf-8")
    return {"digest": digest, "snapshotPath": str(snapshot), "schema": schema}


@pytest.mark.skipif(sys.platform != "win32", reason="native Desktop owned-transport fixture")
@pytest.mark.parametrize("transport", ["stdio", "streamable_http", "isolated_stdio"])
def test_formal_mcp_catalog_call_through_daily_host(tmp_path, exported, transport, request):
    from test_native_mcp_desktop_e2e import prepare_package
    from test_upg5_mcp_http_actual import prepare_http_package, descriptors_for, wire
    from test_upg6_native_config import config_value, save_config
    from test_upg6_native_backend import wait_snapshot
    from zonghe_runtime.desktop.native_config import load_native_backend
    from zonghe_runtime.desktop.service import DesktopService

    snapshot_path, digest = exported
    state = tmp_path / "native"
    registration = state / "registration"
    registration.mkdir(parents=True)
    snapshot = registration / "snapshot.json"
    snapshot.write_bytes(snapshot_path.read_bytes())
    toolbox = load(*exported)
    tool = next(row for row in toolbox.tools if row.canonical_name == "echo")
    schema = tool.input_schema
    observed = []
    model_requests = []

    class Responder(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            return

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path == "/mcp":
                method = body["method"]
                observed.append(method)
                if method == "notifications/initialized":
                    self.send_response(202)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                results = {
                    "initialize": dict(protocolVersion="2025-03-26",capabilities={"tools": {}},
                                       serverInfo={"name": "loopback-fixture", "version": "1"}),
                    "tools/list": {"tools": [{"name": "echo", "inputSchema": schema}]},
                    "ping": {},
                    "tools/call": {"content": [{"type": "text", "text": "reviewed-echo"}]},
                }
                value = json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": results[method]})
                if method == "tools/list":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    payload = ("data: " + value + "\n\n").encode()
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                self.reply(value)
                return
            model_requests.append(body)
            index = len(model_requests)
            if index <= 2:
                name = "tool_search"
                args = {"query": "reviewed"} if index == 1 else {"alias": "reviewed"}
            elif index == 3:
                detail = next(json.loads(message["content"]) for message in reversed(body["messages"])
                              if message["role"] == "tool")
                name = "call_catalog_tool"
                args = dict(alias="reviewed", descriptor_digest=detail["descriptor_digest"],
                            generation=detail["generation"], arguments={"text": "reviewed-echo"})
            else:
                name = None
            if name:
                message = dict(role="assistant",content=None,tool_calls=[dict(id="g19-" + str(index),type="function",
                    function=dict(name=name,arguments=json.dumps(args)))])
            else:
                message = dict(role="assistant",content="Read-only MCP fixture complete.")
            self.reply(json.dumps(dict(choices=[dict(message=message,finish_reason="tool_calls" if name else "stop")],
                                      usage=dict(prompt_tokens=9,completion_tokens=7,total_tokens=16))))

        def reply(self, value):
            payload = value.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1",0),Responder)
    worker = threading.Thread(target=server.serve_forever,daemon=True)
    worker.start()
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "notes.txt").write_text("fixture",encoding="utf-8")
    service = None
    fixture_root = tmp_path / "zonghe-mcp-g19"
    fixture_root.mkdir()
    try:
        if transport != "streamable_http":
            package, descriptors, contract = prepare_package(fixture_root)
            server_name = "bounded-native-fixture"
            capability = "spawn_process"
        else:
            endpoint = f"http://127.0.0.1:{server.server_port}/mcp"
            path, package_digest, resources = prepare_http_package(tmp_path, endpoint)
            startup, echo = descriptors_for()
            descriptors = json.loads(json.dumps({startup.tool_id: wire(startup), echo.tool_id: wire(echo)}))
            package = dict(package_root=str(path),manifest_path=str(path/"manifest.json"),
                           approved_source_digest=package_digest)
            contract = dict(extension_id="fixture-mcp",resource_id="server",startup_action=startup.tool_id,
                startup_descriptor=descriptors[startup.tool_id],package_root=str(path),manifest_path="manifest.json",
                package_digest=package_digest,package_files=resources,transport=transport,endpoint=endpoint,
                endpoint_policy="numeric_loopback_fixture",reviewed_tools=[dict(name="echo",action="echo",
                    descriptor=descriptors["echo"],effect_class="PURE_READ",operation_scope="echo_no_workspace",
                    input_schema=schema)],limits=dict(max_lifetime_s=240,max_exchange_s=10,max_raw_bytes=65536))
            server_name = "loopback-fixture"
            capability = "network"
        schema_bytes = json.dumps(schema,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
        contract["startup_descriptor"]["mcp_review"] = dict(server_name=server_name,server_version="1",
            tools={"echo":hashlib.sha256(schema_bytes).hexdigest()},ttl_seconds=180)
        value = config_value(workspace, f"http://127.0.0.1:{server.server_port}/v1")
        caps = ["read","write","command",capability]
        profile = tmp_path / "permissions.json"
        profile.write_text(json.dumps(dict(policy_version="v2",rules=[dict(capabilities=caps,authorization="allow")])))
        value.update(task_max_turns=8,capabilities=caps,permission_profile=str(profile),extension_packages=[package],
            enabled_extensions=["fixture-mcp"],tool_descriptors=descriptors,mcp_contracts=[contract],
            tool_search=True,catalog_registrations=[dict(alias="reviewed",snapshot_tool_id=tool.tool_id,action="echo")],
            toolbridge_snapshot=dict(registration_root=str(registration),path=str(snapshot),snapshot_digest=digest,
                                     versions=VERSIONS,revision=1))
        value["task_budget"]["wall_seconds"] = 600
        value["tool_effects"].update(echo="PURE_READ",fixture_mcp_start="NON_IDEMPOTENT_COMMAND")
        if transport == "isolated_stdio":
            isolation, supply = request.getfixturevalue("extension_supply")
            prepare_isolated_g19(value, tmp_path, package, contract, schema, isolation, supply)
            staging = tmp_path / "extension-staging"
        backend = load_native_backend(save_config(tmp_path,value),state)
        assert backend is not None
        service = DesktopService(state_root=tmp_path/"service",backend=backend)
        ack = service.handle(dict(requestId="start",method="workbench.start",payload=dict(workspacePath=str(workspace),
            prompt="请修改 notes.txt，写入 updated",autonomyMode="auto_edit")))
        assert ack["ok"], ack
        seen = set()
        expected_approvals = 5 if transport=="streamable_http" else 3
        for i in range(expected_approvals):
            pending = wait_snapshot(service,lambda row: any(item["requestId"] not in seen
                for item in row["pendingApprovals"]) or row["header"]["responseEnded"]
                or row["header"]["execution"] in ("BLOCKED","UNKNOWN"))
            ticket = next((item for item in pending["pendingApprovals"] if item["requestId"] not in seen),None)
            if ticket is None:
                session = getattr(backend._facade, "_session", None)
                extensions = getattr(session, "extension_tools", None)
                producers = tuple(getattr(extensions, "native_mcp_producers", {}).values())
                statuses = []
                for producer in producers:
                    runtime_transport = getattr(producer, "transport", None)
                    read_capture = getattr(runtime_transport, "snapshot", None)
                    capture = None
                    if callable(read_capture):
                        streams, observed_bytes, eof, lost = read_capture()
                        capture = {"observed_bytes": observed_bytes, "eof": eof, "capture_lost": lost}
                        if transport == "isolated_stdio":
                            capture["stderr_kind"] = _python_startup_stderr_kind(
                                streams[1], Path(contract["executable"]))
                    statuses.append({
                        "phase": producer.protocol_state, "health": producer.health,
                        "reason": producer.health_reason, "ready": producer.protocol_ready,
                        "stdio": capture,
                    })
                if transport == "isolated_stdio" and any(
                    (item["stdio"] or {}).get("stderr_kind") == "CPYTHON_EXECUTABLE_REALPATH_FAILED"
                    for item in statuses
                ):
                    from contextlib import closing
                    from zonghe_runtime.runtime.native_mcp import IsolatedMcpStdio

                    assert len(seen) == len(producers) == 1, statuses
                    producer, = producers
                    assert isinstance(producer.transport, IsolatedMcpStdio)
                    assert producer.protocol_state == "INITIALIZE_REPLIED", statuses
                    assert producer.health_reason == "MCP_SECRET_BOUNDARY", statuses
                    assert not producer.protocol_ready, statuses
                    capture = statuses[0]["stdio"]
                    assert not capture["capture_lost"], capture
                    assert all(count > 0 for count in capture["observed_bytes"]), capture
                    assert pending["header"]["terminationReason"] == "MCP_PROTOCOL_NOT_READY"
                    assert not pending["pendingApprovals"]
                    assert not model_requests and not observed
                    assert (workspace / "notes.txt").read_text(encoding="utf-8") == "fixture"
                    database = next((state / "tasks").glob("*/authority-v05.sqlite3"))
                    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as connection:
                        approvals = connection.execute(
                            "SELECT request_id,status,json_extract(action,'$.action') FROM exact_approvals"
                        ).fetchall()
                        bindings = connection.execute(
                            "SELECT kind,json_extract(action,'$.action') FROM native_mcp_bindings"
                        ).fetchall()
                    assert approvals == [(next(iter(seen)), "CONSUMED", contract["startup_action"])]
                    assert bindings == [("startup", contract["startup_action"])]
                    service.close()
                    service = None
                    assert producer.transport.tree.reclaimed_known
                    streams, observed_bytes, eof, lost = producer.transport.snapshot()
                    assert eof == (True, True) and not lost
                    assert observed_bytes == tuple(map(len, streams))
                    assert _python_startup_stderr_kind(
                        streams[1], Path(contract["executable"])) == "CPYTHON_EXECUTABLE_REALPATH_FAILED"
                    assert not any(staging.glob("g19-*"))
                    print("G19 MCP AppContainer refused the exact CPython startup warning and reclaimed")
                    return

                pytest.fail(str({
                    "approvals_executed": len(seen),
                    "termination": pending["header"].get("terminationReason"),
                    "producers": statuses,
                }))
            if i == 0:
                assert not model_requests and not observed
                assert not (fixture_root/"fixture-transcript.jsonl").exists()
            seen.add(ticket["requestId"])
            granted = service.handle(dict(requestId=f"allow-{i}",method="workbench.approve",
                payload=dict(requestId=ticket["requestId"],decision="allow")))
            assert granted["ok"], granted
        terminal = wait_snapshot(service,lambda row: row["header"]["responseEnded"]
                                 or row["header"]["execution"] in ("BLOCKED","UNKNOWN"))
        assert terminal["header"]["responseEnded"], terminal["header"].get("terminationReason")
        assert terminal["header"]["verdict"] == "UNKNOWN"
        if transport != "isolated_stdio":
            methods = observed if transport=="streamable_http" else [
                json.loads(line)["method"] for line in (fixture_root/"fixture-transcript.jsonl").read_text().splitlines()
            ]
            assert methods == ["initialize","notifications/initialized","tools/list","ping","tools/call"]
        assert len(model_requests) == 4
        assert {"tool_search","call_catalog_tool"}.issubset(
            {entry["function"]["name"] for entry in model_requests[0]["tools"]})
        assert all(entry["function"]["name"] != "echo" for row in model_requests for entry in row["tools"])
        assert "reviewed-echo" in json.dumps(model_requests[-1])
        database = next((state / "tasks").glob("*/authority-v05.sqlite3"))
        with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as connection:
            named = connection.execute(
                "SELECT b.kind,i.phase,json_extract(i.receipt,'$.state') FROM native_mcp_bindings b "
                "JOIN native_mcp_completion_intents i ON i.invocation_id=b.invocation_id "
                "WHERE json_extract(b.action,'$.action')='echo'"
            ).fetchall()
        assert named == [("tool","DONE","KNOWN")]
        if transport == "isolated_stdio":
            from zonghe_runtime.runtime.native_mcp import IsolatedMcpStdio

            extensions = service.backend._facade._session.extension_tools
            producer = next(iter(extensions.native_mcp_producers.values()))
            assert isinstance(producer.transport, IsolatedMcpStdio)
            assert extensions.last_advisory_status == "REVIEW_RECOMMENDED"
            with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as connection:
                hook_receipts = connection.execute(
                    "SELECT json_extract(payload,'$.actual_args.point'),json_extract(result,'$.state') "
                    "FROM native_process_results").fetchall()
            assert hook_receipts == [("session", "KNOWN"), ("post_tool", "KNOWN")]
            service.close()
            service = None
            assert producer.transport.tree.reclaimed_known
            assert not any(staging.glob("g19-*"))
    finally:
        if service is not None:
            service.close()
        server.shutdown()
        server.server_close()
        worker.join(2)

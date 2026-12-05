"""Offline controls for Phase 2A's two independent cache paths."""
from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor
import json
import sqlite3
from threading import Event
from types import SimpleNamespace

import pytest

from zonghe_runtime.runtime.cache_marker import CacheMarkerConfig, apply_cache_markers
from test_phase12_openai_wire import (CALL, CORE, RUNTIME, USAGE, enqueue, open_session, peer, response, text_item)
from zonghe_runtime.runtime.context import CompiledContext
from zonghe_runtime.runtime.model_turns import ModelTurnResult, ModelUsage, TurnTermination
from zonghe_runtime.runtime.native_model import NativeModelAdapter
from zonghe_runtime.runtime.openai_compatible import ExactResponseCache, OpenAICompatibleAdapter
from zonghe_runtime.runtime.provider_transport import CancellableTransport
from zonghe_runtime.runtime.providers import ProviderSpec, RateLimitProfile, UsageTelemetry


@pytest.mark.parametrize("protocol,path", [
    ("chat_completions", "chat/completions"), ("openai_responses", "responses"),
])
def test_prompt_key_requires_declared_official_route(protocol, path):
    body = {"model": "gpt-fixture", "stream": False}
    config = CacheMarkerConfig(True, "openai_prompt_cache_key_v1", body["model"])
    endpoint = f"https://api.openai.com:443/v1/{path}"
    marked = apply_cache_markers(body, protocol, config, endpoint=endpoint)
    assert marked["prompt_cache_key"].startswith("zh-pc1-")
    assert len(marked["prompt_cache_key"]) == 39
    for refused in (endpoint.replace("https", "http"), endpoint + "?a=b", endpoint + "#x",
                    endpoint.replace("api.openai.com", "relay.example"),
                    endpoint.replace(":443", ":444"), endpoint.replace("//", "//user@")):
        assert apply_cache_markers(body, protocol, config, endpoint=refused) is body
    assert apply_cache_markers(body, protocol, replace(config, enabled=False), endpoint=endpoint) is body
    assert apply_cache_markers(body, protocol, replace(config, capability=""), endpoint=endpoint) is body


def test_prompt_cache_usage_pair_distinguishes_zero_and_unknown():
    assert UsageTelemetry(input_tokens=20, cached_input_tokens=0).cache_pair() == (20, 0)
    for cached in (None, -1, True, 21):
        assert UsageTelemetry(input_tokens=20, cached_input_tokens=cached).cache_pair() is None


def test_prefix_split_rejoins_original_frame():
    frame = SimpleNamespace(text='<Z0> {"a":"line\\nnext"}\n<Z1> constraints\n<Z2> dynamic\n<Z3> history')
    prefix, tail = CompiledContext.prompt_cache_parts(frame)
    assert prefix.endswith("<Z1> constraints\n")
    assert tail.startswith("<Z2>")
    assert prefix + tail == frame.text


def test_attempt_rollup_is_weighted_and_replay_safe():
    from zonghe_runtime.runtime.providers import cache_telemetry
    def sample(key, pair, *, stage="finished", source="provider", run="run"):
        return dict(version=1, attempt_id=key, run_id=run, phase=stage, cache_source=source,
                    input_tokens=pair[0], cached_input_tokens=pair[1],
                    measurement_source="fixture", local_eligibility="BYPASS_CONTRACT_INCOMPATIBLE")
    early = sample("a", (None, None), stage="started")
    a = sample("a", (10, 2))
    b = sample("b", (90, 18), run="discovery")
    local = sample("c", (None, None), source="local_model_cache")
    rollup = cache_telemetry([early, a, early, b, local], "session", "run")
    assert rollup["providerRequests"] == 2
    assert rollup["cacheHitRatio"] == .2
    assert rollup["providerCachedInputTokens"] == 20
    assert rollup["localHits"] == 1
    assert rollup["costStatus"] == "OFFLINE_ZERO"
    partial = cache_telemetry([a, b, sample("d", (None, None), stage="started")], "session", "run")
    assert partial["cacheHitRatio"] is None
    assert partial["knownSubset"]["cacheHitRatio"] == .2
    assert partial["knownSubset"]["knownSamples"] == 2


def provider_spec(url, *, streaming=False):
    return ProviderSpec(provider_id="cache-fixture", model="gpt-fixture", base_url=url,
                        api_key_env="SYNTHETIC_CACHE_KEY", streaming=streaming,
                        rate_limit=RateLimitProfile(max_retries=0))


def compatible(url, config=None):
    return OpenAICompatibleAdapter(provider_spec(url), native_tools=False, exact_response_cache=config,
        cache_measurement_source="fixture", credential_resolver=lambda _: "synthetic",
        transport=CancellableTransport(provider_id="cache-fixture", use_proxy=False))


def chat_reply(kind="PROPOSE_FINISH", *, complete_usage=True, finish_reason="stop"):
    data = {"kind": kind, "rationale": "checked", "question": "clarify?"}
    usage = dict(prompt_tokens=8, completion_tokens=3, total_tokens=11,
                 prompt_tokens_details={"cached_tokens": 2}, completion_tokens_details={"reasoning_tokens": 1})
    if complete_usage:
        usage["cache_creation_input_tokens"] = 0
    return dict(choices=[dict(message={"content": json.dumps(data)}, finish_reason=finish_reason)], usage=usage)


@pytest.mark.parametrize("protocol", ["chat_completions", "openai_responses"])
def test_native_wire_keeps_protected_bytes_and_append_only_history(protocol):
    marker = CacheMarkerConfig(True, "openai_prompt_cache_key_v1", "gpt-fixture")
    model = NativeModelAdapter(provider_spec("https://api.openai.com/v1"), protocol=protocol,
                               openai_prompt_cache=True, cache_marker_config=marker, credential_resolver=lambda _: "")
    assert model.openai_prompt_cache
    names = ["z_tool", "a_tool"]

    def manifest():
        return SimpleNamespace(model_schema=lambda: [dict(name=name,
            parameters={"type": "object", "properties": {"z": {"enum": ["z", "a"]}, "a": {"type": "string"}}},
            description=name) for name in names])

    wire_key = "input" if protocol == "openai_responses" else "messages"
    tool = lambda value: value if protocol == "openai_responses" else value["function"]
    first = model._request("tail-1", manifest(), protected="protected")
    assert model._cache_prefix_report["prefix_changed_reason"] == "initial"
    first_doc = json.loads(first.body)
    assert "prompt_cache_key" in first_doc
    assert [tool(item)["name"] for item in first_doc["tools"]] == ["a_tool", "z_tool"]
    assert tool(first_doc["tools"][0])["parameters"]["properties"]["z"]["enum"] == ["z", "a"]
    assert list(tool(first_doc["tools"][0])["parameters"]["properties"]) == ["a", "z"]
    first_hash = model._cache_prefix_report["prefix_sha256"]
    names.reverse()
    second = model._request("tail-2", manifest(), protected="protected")
    assert first.body.split(b"tail-1")[0] == second.body.split(b"tail-2")[0]
    assert model._cache_prefix_report == dict(prefix_sha256=first_hash, prefix_changed_reason=None)
    for number in range(5):
        turn = ModelTurnResult(str(number), protocol, TurnTermination.RESPONSE_ENDED, f"assistant-{number}", (), ModelUsage())
        model._history.append(("assistant", turn))
        request = model._request("tail", manifest(), protected="protected")
        document = json.loads(request.body)
        if number <= 3:
            assert model._cache_prefix_report["prefix_changed_reason"] is None
        assert sum(row.get("role") == "assistant" for row in document[wire_key]) == min(number + 1, 4)
        assert document[wire_key][-1]["content"] == "tail"
    assert model._cache_prefix_report["prefix_changed_reason"] == "history_trim"
    assert b"assistant-0" not in request.body
    model._request("tail", manifest(), protected="changed-authority")
    assert model._cache_prefix_report["prefix_changed_reason"] == "protected_zone"
    names.pop()
    model._request("tail", manifest(), protected="changed-authority")
    assert model._cache_prefix_report["prefix_changed_reason"] == "tools"
    old = NativeModelAdapter(provider_spec("https://api.openai.com/v1"), protocol=protocol,
                             cache_marker_config=marker, credential_resolver=lambda _: "")
    vanilla = NativeModelAdapter(old.spec, protocol=protocol, credential_resolver=lambda _: "")
    assert old._request("single frame", manifest()).body == vanilla._request("single frame", manifest()).body
    names.append(names[0])
    with pytest.raises(Exception, match="CACHE_TOOL_SCHEMA_INVALID"):
        model._request("tail", manifest(), protected="protected")


def test_default_off_compat_chat_never_imports_model_cache(peer, monkeypatch):
    import builtins
    original_import = builtins.__import__

    def guarded(name, *args, **kwargs):
        if name == "zonghe_model_cache":
            raise AssertionError("optional dependency loaded on default route")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded)
    enqueue(peer, chat_reply())
    model = compatible(peer[0])
    proposal = model.propose(SimpleNamespace(text="request"))
    assert proposal.kind.name == "PROPOSE_FINISH"
    assert len(peer[2]) == 1
    assert model.local_cache_outcome == "OFF"


def test_native_attempt_log_preserves_wire_and_context_boundaries(tmp_path, peer):
    model = NativeModelAdapter(provider_spec(peer[0]), protocol="openai_responses",
                               openai_prompt_cache=True, credential_resolver=lambda _: "")
    enqueue(peer, response([CALL]))
    enqueue(peer, response([text_item("Finished")], usage=dict(USAGE, input_tokens_details={})))
    session = open_session(tmp_path, model)
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="phase2a-attempt-log")
        result = session.execute_loop()
        assert result.public_text == "Finished"
        samples = list(session.cache_attempts())
        assert [row["phase"] for row in samples] == ["started", "finished", "started", "finished"]
        assert samples[1]["cached_input_tokens"] == 2
        assert samples[3]["cached_input_tokens"] is None
        assert samples[3]["local_eligibility"] == "BYPASS_CONTRACT_INCOMPATIBLE"
        bodies = [wire for _, wire, _ in peer[2]]
        assert bodies[0]["input"][0] == bodies[1]["input"][0]
        assert all("prompt_cache_key" not in wire for wire in bodies)
        assert any(item.get("type") == "function_call_output" for item in bodies[1]["input"])
        assert all("MODEL_CACHE_ATTEMPT" not in json.dumps(wire) and "prefix_sha256" not in json.dumps(wire)
                   for wire in bodies)
    finally:
        session.close()


def test_real_host_cli_status_and_snapshot_share_cache_telemetry(tmp_path, peer, capsys):
    from test_upg6_native_backend import wait_snapshot
    from zonghe_runtime.desktop.backend import NativeBackendConfig, NativeDesktopBackend
    from zonghe_runtime.desktop.local_channel import LocalChannelServer
    from zonghe_runtime.desktop.native_config import NativeProviderConfig, NativeProviderService
    from zonghe_runtime.desktop.service import DesktopService
    from zonghe_runtime.runtime.native_cli import main
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds

    workspace, state = tmp_path / "workspace", tmp_path / "state"
    workspace.mkdir()
    profile = NativeProviderConfig(provider_id="cache-fixture", name="Fixture", model="gpt-fixture",
        protocol="openai_responses", base_url=peer[0], credential_mode="none", streaming=False)
    provider = NativeProviderService(profile, test_profile=True, max_output_bytes=65536)
    config = NativeBackendConfig(core_root=CORE, runtime_root=RUNTIME, state_root=tmp_path / "native",
        workspace_allowlist=(workspace,), provider_service=provider,
        task_budget=ResourceBounds(requests=10, tool_calls=10, tokens=10000, output_bytes=1000000, wall_seconds=300),
        model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=2000, output_bytes=4096, wall_seconds=30),
        tool_call_bounds=ResourceBounds(requests=0, tool_calls=1, tokens=0, output_bytes=65536, wall_seconds=30))
    enqueue(peer, response([text_item("Offline fixture answer")]))
    with DesktopService(state_root=state, backend=NativeDesktopBackend(config)) as service, LocalChannelServer(service):
        start = service.handle(dict(requestId="cache-cli-start", method="workbench.start",
                                    payload=dict(workspacePath=str(workspace), prompt="Read-only fixture")))
        assert start["ok"], start
        session = start["result"]["taskId"]
        snapshot = wait_snapshot(service, lambda value: bool(value.get("cacheTelemetry", {}).get("cacheHitRatio")))
        assert main(["--state-root", str(state), "status", "--session", session]) == 0
        reply = json.loads(capsys.readouterr().out)
        assert reply["ok"]
        cli = reply["result"]
        assert cli["cacheTelemetry"] == snapshot["cacheTelemetry"]
        assert cli["cacheTelemetry"]["providerRequests"] == 1
        assert cli["cacheTelemetry"]["cacheHitRatio"] == 2 / 7
        assert cli["cacheTelemetry"]["costStatus"] == "OFFLINE_ZERO"
    assert len(peer[2]) == 1
    assert len([message for message in peer[2][0][1]["input"] if message.get("role") == "user"]) == 1


def test_activity_telemetry_deduplicates_on_reopen_and_ignores_other_runs(tmp_path):
    from zonghe_runtime.desktop.activity import ActivityJournal
    from zonghe_runtime.runtime.providers import cache_telemetry
    path = tmp_path / "journal.sqlite3"
    start = dict(event="MODEL_CACHE_ATTEMPT", version=1, attempt_id="attempt-a", run_id="run",
                 phase="started", cache_source="provider", measurement_source="fixture")
    finished = dict(start, phase="finished", input_tokens=0, cached_input_tokens=0)
    journal = ActivityJournal(path, "session")
    journal.store_cache_attempts([start, finished], "run")
    journal.close()
    journal = ActivityJournal(path, "session")
    try:
        journal.store_cache_attempts([start, finished, dict(start, run_id="unrelated")], "run")
        assert journal.cache_attempts("run") == [finished]
        assert journal.cache_attempts("unrelated") == []
        view = cache_telemetry(journal.cache_attempts("run"), "session", "run")
        assert view["providerCachedInputTokens"] == 0 and view["cacheHitRatio"] is None
    finally:
        journal.close()


def test_exact_cas_uses_current_core_and_misses_partition_changes(tmp_path, peer, monkeypatch):
    pytest.importorskip("zonghe_model_cache")
    from zonghe_runtime.runtime.budgeted_model import PersistentWindowRequestGate
    root = tmp_path / "run"
    root.mkdir()
    workspace = root / "workspace"
    config = ExactResponseCache(tmp_path / "cache", workspace, "account-a", "workspace-a")
    model = compatible(peer[0], config)
    samples = []
    model.facts.cache_event_sink = samples.append
    session = open_session(root, model, tokens=100)
    enqueue(peer, chat_reply())
    try:
        session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="phase2a-cas-core")
        expected = SimpleNamespace(text="precise input")
        first = model.propose(expected)
        assert len(peer[2]) == 1 and model.local_cache_outcome == "MISS"
        count = model._transport.dispatch_count
        def reject_egress(*args, **kwargs):
            raise AssertionError("local hit attempted to charge G16")
        with monkeypatch.context() as isolated:
            isolated.setattr(PersistentWindowRequestGate, "from_env", reject_egress)
            replay = model.propose(expected)
        assert replay == first and replay is not first
        assert model.last_cache_source == "local_model_cache"
        assert model._transport.completion_binding() is None
        assert model._transport.dispatch_count == count
        assert samples[-1]["cache_source"] == "local_model_cache"
        assert samples[-1]["provider_requests"] == 0 and samples[-1]["core_model_requests"] == 1
        assert samples[-1]["flight_status"] == "UNSUPPORTED_OWNER_BOUND"
        with ThreadPoolExecutor(max_workers=1) as threads:
            with pytest.raises(RuntimeError, match="Only the request owner"):
                threads.submit(model.propose, expected).result(timeout=10)
        assert len(peer[2]) == 1
        assert session.core.budget_view()["occupied"]["requests"] == 2
        assert session.core.budget_view()["occupied"]["tokens"] == 11
        baseline = model._request_body(expected, streamed=False)
        for changed in (
            {**baseline, "model": "other-model"},
            {**baseline, "messages": [dict(role="system", content="different instructions"), baseline["messages"][1]]},
            {**baseline, "tools": [{"type": "function", "function": {
                "name": "review", "description": "Review", "parameters": {"type": "object"}}}], "tool_choice": "auto"},
            {**baseline, "stream": True},
        ):
            result = model._exact_cache_lookup(changed)
            assert result is not None and result[3] is None
            assert model.local_cache_outcome == "MISS"
        for changed in (
            {**baseline, "reasoning_effort": "high"},
            {**baseline, "messages": [*baseline["messages"], {"role": "user", "content": "third"}]},
            {"model": baseline["model"], "instructions": "system", "input": "request", "stream": False},
        ):
            assert model._exact_cache_lookup(changed) is None
            assert model.local_cache_outcome == "BYPASS_CONTRACT_INCOMPATIBLE"
        other_workspace = tmp_path / "other-workspace"
        other_workspace.mkdir()
        model.exact_response_cache = replace(config, workspace=other_workspace)
        assert model._exact_cache_lookup(baseline) is None
        assert model.local_cache_outcome == "BYPASS_WORKSPACE_MISMATCH"
        model.exact_response_cache = config
        original_spec = model.spec
        model.spec = replace(original_spec, base_url=peer[0] + "/other-route")
        assert model._exact_cache_lookup(baseline)[3] is None and model.local_cache_outcome == "MISS"
        model.spec = original_spec
        for change, text in ((config, "different input"), (replace(config, account_generation="account-b"), expected.text)):
            model.exact_response_cache = change
            enqueue(peer, chat_reply(complete_usage=False))
            model.propose(SimpleNamespace(text=text))
            assert model.local_cache_outcome == "MISS"
        assert len(peer[2]) == 3
        model.exact_response_cache = config
        databases = list(config.private_root.glob("*/responses.sqlite3"))
        def contains_response(path):
            with sqlite3.connect(path) as sql:
                return sql.execute("SELECT count(*) FROM request_map").fetchone() == (1,)
        database = next(path for path in databases if contains_response(path))
        with sqlite3.connect(database) as sql:
            sql.execute("UPDATE request_map SET entry_digest=? WHERE invalidated=0",
                        ("f" * 64,))
        enqueue(peer, chat_reply())
        model.propose(expected)
        assert model.local_cache_outcome == "CORRUPT_REFUSAL"
        with sqlite3.connect(database) as sql:
            assert sql.execute("SELECT invalidated FROM request_map").fetchone() == (1,)
    finally:
        session.close()


def test_offline_mc3_two_waiters_one_producer_and_independent_cancel(peer, tmp_path):
    mc = pytest.importorskip("zonghe_model_cache")
    transport = compatible(peer[0])
    turn = SimpleNamespace(text="request")
    body = transport._request_body(turn, streamed=False)
    request = mc.canonical_request_from_runtime_body(body, workspace_namespace=mc.workspace_namespace(tmp_path),
                                                      provider_id="cache-fixture")
    identity = mc.derive_identity(request)
    profile = mc.ExecutionProfile(credential_identity=mc.new_credential_identity())
    key = mc.flight_key_for(mc.canonical_key_material_bytes(mc.build_key_material(identity).as_dict()), profile)
    coordinator = mc.SingleFlightCoordinator()
    enqueue(peer, chat_reply())
    executing, release, follower_joined = Event(), Event(), Event()
    calls = []

    def produce(flight):
        calls.append(flight)
        executing.set()
        assert release.wait(10)
        return transport.propose(turn).rationale

    with ThreadPoolExecutor(max_workers=2) as threads:
        first = threads.submit(coordinator.run, key, produce, timeout=10)
        assert executing.wait(5)
        second = threads.submit(coordinator.run, key, produce, timeout=10,
            phase_hook=lambda phase: follower_joined.set() if phase == "waiter_registered" else None)
        try:
            assert follower_joined.wait(5)
            flight = calls[0]
            with flight._lock:
                _, waiter = flight._waiters.values()
            assert coordinator.cancel(waiter, flight)
            with pytest.raises(mc.WaiterCancelled):
                second.result(5)
        finally:
            release.set()
        assert first.result(5).value == "checked"
    assert len(calls) == len(peer[2]) == 1
    assert peer[2][0][1] == body

import json
import sys
from pathlib import Path
from unittest.mock import patch
import pytest
from zonghe_runtime.runtime.session import RuntimeSession,SessionRefused
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
RUNTIME=Path(__file__).resolve().parents[2];CORE=RUNTIME.parent/"core"
# Core is a sibling checkout, not an installed dependency of this venv; the workspace identity
# helper it owns is needed to bind a host config to the real workspace it names.
if str(CORE/"src") not in sys.path:sys.path.insert(0,str(CORE/"src"))
from veritas.owner_migration import workspace_identity

def native_files(tmp_path):
    ws=tmp_path/"workspace";ws.mkdir();(ws/"notes.txt").write_text("native note",encoding="utf-8")
    spec={"task_id":"T-NATIVE-SESSION","spec_version":2,"repo_root":str(ws),"request":"inspect note","allowed_paths":["."],
        "success_conditions":[{"criterion_id":"C-1","description":"read note","evidence_method":"read_file","evidence_paths":["notes.txt"]}]}
    specpath=ws/"spec.json";specpath.write_text(json.dumps(spec),encoding="utf-8")
    # A host config must name ONE authority source (Core: HOST_AUTHORITY_SOURCE_REQUIRED).
    # The raw spec_ref route stores spec.model_dump() as the authority record, which carries no
    # schema_version / admission_id; Core native_acceptance._binding then refuses the run with
    # READMIT_REQUIRED. The legal route is Core own draft admission (authority.admit_task), which
    # is what production desktop/backend.py uses: it yields a TaskAuthority with schema_version=3,
    # an admission_id and the admitted spec.
    draft={"draft_id":"native-session-draft","schema_version":3,"user_intent":"inspect note",
        "request":{"value":"inspect note","origin":"user"},
        "success_conditions":[{"value":"read note","origin":"user"}],
        "allowed_paths":[{"value":".","origin":"user"}],"repo_root":str(ws)}
    config={"task_id":spec["task_id"],"workspace_id":workspace_identity(str(ws))["workspace_id"],"draft":draft,
        "workspace_registry_path":str(tmp_path/"workspace-registry.sqlite3"),
        "entry_qualification":"offline_disposable_v05","runtime_source_root":None,
        "budget":{"requests":20,"tool_calls":20,"tokens":100000,"output_bytes":1000000,"wall_seconds":10000},
        "capabilities":["read"],"holder":"runtime-session-test","lease_expires_at":"2999-01-01T00:00:00Z",
        "tool_effects":{"read_file":"PURE_READ"}}
    host=tmp_path/"host.json";host.write_text(json.dumps(config),encoding="utf-8")
    profile=tmp_path/"profile.json";profile.write_text(json.dumps({"policy_version":"v2","rules":[{"capabilities":["read"],"authorization":"allow"}]}),encoding="utf-8")
    return ws,host,profile

def bounds():return ResourceBounds(requests=0,tool_calls=1,tokens=0,output_bytes=65536,wall_seconds=30)

def test_explicit_v05_session_opens_same_peer_and_verifies_host_owner(tmp_path,monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    with patch("zonghe_runtime.runtime.session.build_production_core_client",side_effect=AssertionError("must not fall back")):
        session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"runtime-state",
            native_host_config=host,tool_call_bounds=bounds(),permission_profile=profile,use_workspace_catalogue=True)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="native-wave2")
        assert session.core.protocol=="ZR-ABI/0.5"
        assert session.recovery.status.may_continue
        assert session.recovery.writer.holder==session.core.holder
        assert session.core.verify_owner().valid
    finally:session.close()


def test_invalid_explicit_v05_never_falls_back(tmp_path,monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path);host.write_text("{}",encoding="utf-8")
    with patch("zonghe_runtime.runtime.session.build_production_core_client",side_effect=AssertionError("legacy fallback forbidden")):
        with pytest.raises(SessionRefused):
            RuntimeSession(core_root=CORE,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",native_host_config=host,tool_call_bounds=bounds())


def test_same_native_session_loop_accounts_actual_model_transport_request(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.openai_compatible import OpenAICompatibleAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec,RateLimitProfile
    from zonghe_runtime.runtime.provider_transport import HttpResponse
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    class OfflineTransport:
        calls=0
        def send(self,request,*,timeout_s):
            self.calls+=1
            return HttpResponse(200,{},json.dumps({"choices":[{"message":{"content":json.dumps({"kind":"REQUEST_INPUT","question":"which note?"})},"finish_reason":"stop"}],
                "usage":{"prompt_tokens":7,"completion_tokens":3,"total_tokens":10}}).encode())
    transport=OfflineTransport()
    spec=ProviderSpec(provider_id="offline",model="offline-model",base_url="https://example.invalid",api_key_env="UNUSED_SYNTHETIC_TEST_KEY",rate_limit=RateLimitProfile(max_retries=0))
    model=OpenAICompatibleAdapter(spec,transport=transport,credential_resolver=lambda _spec:"synthetic-fixture")
    modelbounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=4096,wall_seconds=30)
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",native_host_config=host,
        tool_call_bounds=bounds(),model_request_bounds=modelbounds,model=model,permission_profile=profile,use_workspace_catalogue=True)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="model-loop")
        result=session.execute_loop()
        assert result.outcome.value=="ASKED_HUMAN"
        usage=session.core.budget_view()["occupied"]
        assert transport.calls==1
        assert usage["requests"]==1 and usage["tokens"]==10
        assert session.last_run_snapshot.question_id
    finally:session.close()


def test_explicit_native_missing_bounds_is_config_required_before_core(tmp_path):
    ws,host,profile=native_files(tmp_path)
    with patch("zonghe_runtime.runtime.session.build_production_core_client",side_effect=AssertionError("no legacy fallback")):
        with pytest.raises(SessionRefused,match="CONFIG_REQUIRED"):
            RuntimeSession(core_root=CORE,workspace=ws,meta_root=tmp_path/"meta",native_host_config=host)


def test_native_loop_refuses_unbudgeted_model_adapter_before_call(tmp_path,monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    class Unbudgeted:
        calls=0
        def propose(self,turn):self.calls+=1;raise AssertionError("unbudgeted model called")
    model=Unbudgeted();modelbounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=4096,wall_seconds=30)
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",native_host_config=host,
        tool_call_bounds=bounds(),model_request_bounds=modelbounds,model=model,permission_profile=profile,use_workspace_catalogue=True)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="unbudgeted-model")
        with pytest.raises(SessionRefused,match="CONFIG_REQUIRED"):session.execute_loop()
        assert model.calls==0
    finally:session.close()


def test_native_facade_does_not_record_local_grant_as_core_approval(tmp_path):
    from types import SimpleNamespace
    from zonghe_runtime.desktop.facade import IntegratedDesktopFacade
    from zonghe_runtime.runtime.approval_store import ApprovalStore
    facade=IntegratedDesktopFacade.__new__(IntegratedDesktopFacade)
    store=ApprovalStore(tmp_path/"approvals.json")
    facade._session=SimpleNamespace(native_host_config=tmp_path/"host.json",approvals=store)
    facade._history=[]
    with pytest.raises(SessionRefused,match="APPROVAL_UNAVAILABLE"):
        facade.decide_approval(tool_id="read_file",action="digest",decision="allow-once")
    assert store.peek("read_file","digest") is None


def test_same_native_session_loop_dispatches_and_settles_real_tool_between_requests(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.openai_compatible import OpenAICompatibleAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec,RateLimitProfile
    from zonghe_runtime.runtime.provider_transport import HttpResponse
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    class OfflineTransport:
        calls=0
        def send(self,request,*,timeout_s):
            self.calls+=1
            proposal={"kind":"TOOL_CALL","tool":"read_file","arguments":{"path":"notes.txt"}} if self.calls==1 else {"kind":"REQUEST_INPUT","question":"what next?"}
            return HttpResponse(200,{},json.dumps({"choices":[{"message":{"content":json.dumps(proposal)},"finish_reason":"stop"}],
                "usage":{"prompt_tokens":7,"completion_tokens":3,"total_tokens":10}}).encode())
    transport=OfflineTransport()
    model=OpenAICompatibleAdapter(ProviderSpec(provider_id="offline",model="offline",base_url="https://example.invalid",api_key_env="UNUSED_SYNTHETIC_TEST_KEY",rate_limit=RateLimitProfile(max_retries=0)),
        transport=transport,credential_resolver=lambda _spec:"synthetic-fixture")
    modelbounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=4096,wall_seconds=30)
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",native_host_config=host,
        tool_call_bounds=bounds(),model_request_bounds=modelbounds,model=model,permission_profile=profile,use_workspace_catalogue=True)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="whole-loop")
        result=session.execute_loop()
        usage=session.core.budget_view()["occupied"]
        assert result.outcome.value=="ASKED_HUMAN"
        assert transport.calls==2 and usage["requests"]==2 and usage["tokens"]==20
        assert usage["tool_calls"]==1
        assert session.broker.adapters["read_file"].invocations
        assert any("state=SETTLED" in e.entry.detail for e in session.log.entries)
        assert session.last_run_snapshot.core_verdict is None
        from zonghe_runtime.desktop.facade import IntegratedDesktopFacade
        from zonghe_runtime.runtime.artifacts import ReadRefusal
        facade=IntegratedDesktopFacade.__new__(IntegratedDesktopFacade);facade._session=session
        rows=facade.artifact_catalogue()
        assert len(rows)==1 and rows[0]["partial"] is False
        chunk,refusal=facade.read_artifact(artifact_id=rows[0]["artifact_id"],limit=4)
        assert refusal is None and chunk.content=="nati"
        assert facade.read_artifact(artifact_id="foreign:artifact",limit=4)[1] is ReadRefusal.UNKNOWN_ARTIFACT
        assert facade.read_artifact(artifact_id=rows[0]["artifact_id"],limit=100000)[1] is ReadRefusal.INVALID_PAGE
        assert facade.execution_control=="running"
    finally:session.close()


def test_native_workspace_mismatch_refuses_before_adapter_call(tmp_path,monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path);other=tmp_path/"other";other.mkdir()
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=other,meta_root=tmp_path/"meta",run_home=tmp_path/"state",native_host_config=host,
        tool_call_bounds=bounds(),permission_profile=profile,use_workspace_catalogue=True)
    try:
        with pytest.raises(SessionRefused,match="WORKSPACE_BINDING_MISMATCH"):
            session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="wrong-workspace")
        assert not session.broker.adapters["read_file"].invocations
        assert session.core.budget_view()["occupied"]["tool_calls"]==0
    finally:session.close()


def test_native_open_attaches_durable_inbox_and_accepts_matching_spec_alias(tmp_path,monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",native_host_config=host,
        tool_call_bounds=bounds(),permission_profile=profile,use_workspace_catalogue=True)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="native-inbox")
        assert session.inbox_service is not None
        receipt,refusal=session.inbox_service.submit(request_id="hello",kind="steer",content="use the note")
        assert receipt is not None and refusal is None
        assert list((session.run_home/"inbox").glob("*.json"))
    finally:session.close()


def test_native_facade_passes_bounds_and_explicit_runtime_state_home(tmp_path,monkeypatch):
    from zonghe_runtime.desktop.facade import IntegratedDesktopFacade
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path);state=tmp_path/"explicit-runtime"
    facade=IntegratedDesktopFacade(core_root=CORE,runtime_root=RUNTIME,default_meta_root=tmp_path/"meta",run_home=state,
        native_host_config=host,tool_call_bounds=bounds(),permission_profile=profile,use_workspace_catalogue=True)
    facade.choose_workspace(ws)
    try:
        assert facade.start(spec_ref="T-NATIVE-SESSION",idempotency_key="native-facade") is None
        assert facade._session.core.protocol=="ZR-ABI/0.5"
        assert facade._session.run_home==state.resolve()
        assert facade._session.broker.tool_call_bounds==bounds()
        assert facade._session.inbox_service is not None
    finally:facade.stop()

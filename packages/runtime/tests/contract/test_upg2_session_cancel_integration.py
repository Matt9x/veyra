import json
from pathlib import Path
from threading import Event, Thread
import pytest
from zonghe_runtime.runtime.session import RuntimeSession
from zonghe_runtime.runtime.providers import ProviderFailure, ProviderFailureKind

RUNTIME=Path(__file__).resolve().parents[2]
CORE=RUNTIME.parent / "core"

class CancelledProvider:
    name="offline-cancellation-transport"
    def __init__(self):self.started=Event();self.cancelled=Event()
    def cancel(self):self.cancelled.set()
    def propose(self,turn):
        self.started.set()
        assert self.cancelled.wait(5), "test input thread did not cancel"
        raise ProviderFailure("request cancelled",kind=ProviderFailureKind.CONNECTION_FAILED,provider_id="offline")


def test_inflight_cancel_preserves_snapshot_and_durable_fact_with_real_peer(tmp_path,monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    workspace=tmp_path/"workspace";workspace.mkdir()
    spec={"task_id":"T-CANCEL-WAVE2","spec_version":2,"repo_root":str(workspace),"request":"cancel safely",
          "success_conditions":[{"criterion_id":"C-1","description":"needs evidence","evidence_method":"read_file","evidence_paths":["notes.txt"]}]}
    (workspace/"spec.json").write_text(json.dumps(spec),encoding="utf-8")
    model=CancelledProvider()
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=workspace,meta_root=workspace,run_home=tmp_path/"state",model=model,use_workspace_catalogue=True)
    try:
        session.open(spec_ref="spec.json", idempotency_key="cancel-wave2")
        service=session.attach_inbox()
        errors=[]
        def cancel():
            try:
                assert model.started.wait(5)
                service.submit(request_id="cancel-wave2",kind="control",content="cancel",payload={"verb":"cancel"})
            except BaseException as exc:errors.append(exc)
        sender=Thread(target=cancel);sender.start()
        try:result=session.execute_loop()
        finally:sender.join(7)
        assert not errors
        assert result.termination_reason == "USER_CANCEL"
        assert result.core_decision is None
        assert session.last_run_snapshot.core_verdict is None
        assert session.last_run_snapshot.outcome == "STOPPED_FOR_SAFETY"
        assert session.execution_control == "cancel"
        assert any("USER_CANCEL" in entry.entry.detail for entry in session.log.entries)
        assert list((session.run_home/"inbox").glob("*.json"))
    finally:session.close()


def test_native_inflight_cancel_settles_usage_unknown_without_refund(tmp_path,monkeypatch):
    from test_upg1_session_v05_composition import native_files,bounds
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    from zonghe_runtime.runtime.openai_compatible import OpenAICompatibleAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec,RateLimitProfile
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    class BlockingTransport:
        def __init__(self):self.started=Event();self.cancelled=Event()
        def cancel(self):self.cancelled.set()
        def send(self,request,*,timeout_s):
            self.started.set();assert self.cancelled.wait(5)
            raise ProviderFailure("REQUEST_CANCELLED",kind=ProviderFailureKind.STREAM_INTERRUPTED,provider_id="offline")
    transport=BlockingTransport()
    model=OpenAICompatibleAdapter(ProviderSpec(provider_id="offline",model="offline",base_url="https://example.invalid",api_key_env="UNUSED_SYNTHETIC_TEST_KEY",rate_limit=RateLimitProfile(max_retries=0)),
        transport=transport,credential_resolver=lambda _spec:"synthetic-fixture")
    modelbounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=4096,wall_seconds=30)
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",native_host_config=host,
        tool_call_bounds=bounds(),model_request_bounds=modelbounds,model=model,permission_profile=profile,use_workspace_catalogue=True)
    original_close=session.close;captured={}
    def close():
        if not session.closed:captured.update(session.core.budget_view()["occupied"])
        return original_close()
    session.close=close
    errors=[]
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="native-cancel")
        service=session.attach_inbox()
        def cancel():
            try:
                assert transport.started.wait(5)
                service.submit(request_id="native-cancel",kind="control",content="cancel",payload={"verb":"cancel"})
            except BaseException as exc:errors.append(exc)
        sender=Thread(target=cancel);sender.start()
        try:result=session.execute_loop()
        finally:sender.join(7)
        assert not errors
        assert result.termination_reason=="USER_CANCEL" and result.core_decision is None
        assert session.last_run_snapshot.core_verdict is None
        assert session.last_run_snapshot.input_tokens is None
        assert captured["requests"]==1
        assert captured["tokens"]==50 and captured["output_bytes"]==4096
        assert any("USER_CANCEL" in e.entry.detail for e in session.log.entries)
    finally:session.close()

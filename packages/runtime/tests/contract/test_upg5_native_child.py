import pytest
from test_upg1_session_v05_composition import native_files,bounds,CORE,RUNTIME
from test_upg2_native_model_v2 import Transport,reply
from zonghe_runtime.runtime.session import RuntimeSession
from zonghe_runtime.runtime.native_model import NativeModelAdapter
from zonghe_runtime.runtime.providers import ProviderSpec,RateLimitProfile
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
from zonghe_runtime.runtime.tools import ToolInvocation


def test_native_child_reuses_v2_loop_same_core_with_real_parent_slice(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.native_child import NativeChildConfig,NativeChildAdapter
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    transport=Transport([reply("chat_completions",calls=(("read_file",{"path":"notes.txt"}),)),reply("chat_completions",text="DONE is only my claim")])
    made=[]
    def factory(**context):
        made.append(context)
        return NativeModelAdapter(ProviderSpec(provider_id="child",model="offline",base_url="https://example.invalid/v1",api_key_env="UNUSED",rate_limit=RateLimitProfile(max_retries=0)),transport=transport,credential_resolver=lambda _:"")
    config=NativeChildConfig(model_factory=factory,aggregate_bounds=ResourceBounds(requests=2,tool_calls=2,tokens=100,output_bytes=200000,wall_seconds=120),
        model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=8192,wall_seconds=30),tool_call_bounds=bounds())
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",native_host_config=host,tool_call_bounds=bounds(),permission_profile=profile,use_workspace_catalogue=True)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="child")
        adapter=NativeChildAdapter(session=session,config=config)
        outcome=adapter.invoke(ToolInvocation(attempt_id="trusted-parent-inv",tool_id="delegate_subagent",args_digest="d",args={"brief":{"objective":"inspect notes only"}}))
        assert not outcome.outcome_unknown
        assert "UNTRUSTED_CLAIM" in outcome.payload and "DONE is only my claim" in outcome.payload
        assert adapter.last_loop.core is session.core
        assert adapter.last_loop is not session._last_loop
        assert len(session.broker.adapters["read_file"].invocations)==1
        occupied=session.core.budget_view()["occupied"]
        assert occupied["requests"]==2 and occupied["tool_calls"]==1 and occupied["tokens"]==20
        assert adapter.last_child_log.path.exists()
        body=transport.requests[0].body.decode()
        assert "inspect notes only" in body and "delegate_subagent" not in body and "propose_finish" not in body
    finally:session.close()

def test_parent_v2_batch_dispatches_child_and_returns_untrusted_result(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.native_child import NativeChildConfig,NativeChildAdapter
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec,RateLimitProfile
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    host_data=__import__("json").loads(host.read_text(encoding="utf-8"))
    host_data["tool_effects"]["delegate_subagent"]="PURE_READ"
    host.write_text(__import__("json").dumps(host_data),encoding="utf-8")
    parent_transport=Transport([reply("chat_completions",calls=(("delegate_subagent",{"brief":{"objective":"inspect notes.txt"}}),)),
        reply("chat_completions",text="I reviewed the child observation")])
    parent_model=NativeModelAdapter(ProviderSpec(provider_id="parent",model="offline",base_url="https://example.invalid/v1",api_key_env="UNUSED",
        rate_limit=RateLimitProfile(max_retries=0)),transport=parent_transport,credential_resolver=lambda _:"")
    child_transport=Transport([reply("chat_completions",calls=(("read_file",{"path":"notes.txt"}),)),
        reply("chat_completions",text="DONE is only the child's claim")])
    child_models=[]
    def child_factory(**_context):
        child=NativeModelAdapter(ProviderSpec(provider_id="child",model="offline",base_url="https://example.invalid/v1",api_key_env="UNUSED",
            rate_limit=RateLimitProfile(max_retries=0)),transport=child_transport,credential_resolver=lambda _:"")
        child_models.append(child)
        return child
    child_config=NativeChildConfig(model_factory=child_factory,
        aggregate_bounds=ResourceBounds(requests=2,tool_calls=2,tokens=100,output_bytes=200000,wall_seconds=120),
        model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=8192,wall_seconds=30),tool_call_bounds=bounds())
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",
        native_host_config=host,tool_call_bounds=bounds(),model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=8192,wall_seconds=30),
        model=parent_model,permission_profile=profile,use_workspace_catalogue=True,native_child_config=child_config)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="parent-v2-child")
        result=session.execute_loop()
        assert result.outcome.value=="RESPONSE_ENDED" and result.core_decision is None
        assert result.public_text=="I reviewed the child observation"
        assert len(parent_transport.requests)==2 and len(child_transport.requests)==2
        assert len(session.broker.adapters["delegate_subagent"].invocations)==1
        assert len(session.broker.adapters["read_file"].invocations)==1
        parent_followup=parent_transport.requests[1].body.decode()
        assert "UNTRUSTED_CLAIM" in parent_followup and "DONE is only the child's claim" in parent_followup
        child_request=child_transport.requests[0].body.decode()
        assert '"read_file"' in child_request and "delegate_subagent" not in child_request and "propose_finish" not in child_request
        child=session.broker.adapters["delegate_subagent"]
        assert child_models[0]._cancelled.is_set()
        assert session.core._run_id==session.run_id
        assert child.last_child_log.run_id==child.last_child_session_id!=session.run_id
        assert child_models[0]._transport.parent_reservation_id==child.last_parent_reservation_id
        assert child_models[0]._transport.child_session_id==child.last_child_session_id
        import sqlite3
        with pytest.raises(sqlite3.ProgrammingError):child.last_child_log._conn.execute("SELECT 1")
        occupied=session.core.budget_view()["occupied"]
        assert occupied["requests"]==4 and occupied["tool_calls"]==2 and occupied["tokens"]==40
        replay_adapter=NativeChildAdapter(session=session,config=child_config)
        replay=replay_adapter.invoke(session.broker.adapters["delegate_subagent"].invocations[0])
        assert replay.outcome_unknown
        assert len(parent_transport.requests)==2 and len(child_transport.requests)==2
        assert len(child_models)==1,"recovery must not even construct another child model for an issued id"
    finally:session.close()

def test_child_question_stops_parent_model_after_first_batch(tmp_path,monkeypatch):
    from test_upg2_native_model_v2 import Transport,reply
    from zonghe_runtime.runtime.native_child import NativeChildConfig
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec,RateLimitProfile
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    host_data=__import__("json").loads(host.read_text(encoding="utf-8"))
    host_data["tool_effects"]["delegate_subagent"]="PURE_READ"
    host.write_text(__import__("json").dumps(host_data),encoding="utf-8")
    parent_transport=Transport([reply("chat_completions",calls=(("delegate_subagent",{"brief":{"objective":"inspect notes.txt"}}),)),
        reply("chat_completions",text="must not be reached")])
    parent_model=NativeModelAdapter(ProviderSpec(provider_id="parent",model="offline",base_url="https://example.invalid/v1",api_key_env="UNUSED",
        rate_limit=RateLimitProfile(max_retries=0)),transport=parent_transport,credential_resolver=lambda _:"")
    child_transport=Transport([reply("chat_completions",calls=(("request_input",{"question":"Which note should I inspect?"}),))])
    def child_factory(**_context):
        return NativeModelAdapter(ProviderSpec(provider_id="child",model="offline",base_url="https://example.invalid/v1",api_key_env="UNUSED",
            rate_limit=RateLimitProfile(max_retries=0)),transport=child_transport,credential_resolver=lambda _:"")
    child_config=NativeChildConfig(model_factory=child_factory,
        aggregate_bounds=ResourceBounds(requests=2,tool_calls=2,tokens=100,output_bytes=200000,wall_seconds=120),
        model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=8192,wall_seconds=30),tool_call_bounds=bounds())
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",
        native_host_config=host,tool_call_bounds=bounds(),model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=8192,wall_seconds=30),
        model=parent_model,permission_profile=profile,use_workspace_catalogue=True,native_child_config=child_config)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="parent-v2-child-ask")
        result=session.execute_loop()
        child=session.broker.adapters["delegate_subagent"]
        assert result.termination_reason=="UNKNOWN_ACTION_REQUIRES_REVIEW"
        assert len(parent_transport.requests)==1 and len(child_transport.requests)==1
        assert any("ASK_HUMAN: Which note should I inspect?" in entry.entry.detail for entry in child.last_child_log.entries)
        assert child.last_child_close_result.closed and child.last_parent_settlement.outcome_certainty=="known"
    finally:session.close()

def test_child_factory_failure_closes_empty_slice_without_replaying(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.native_child import NativeChildConfig
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    config=NativeChildConfig(model_factory=lambda **_:(_ for _ in ()).throw(RuntimeError("offline child factory")),
        aggregate_bounds=ResourceBounds(requests=2,tool_calls=2,tokens=100,output_bytes=200000,wall_seconds=120),
        model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=8192,wall_seconds=30),tool_call_bounds=bounds())
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",
        native_host_config=host,tool_call_bounds=bounds(),permission_profile=profile,use_workspace_catalogue=True,native_child_config=config)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="child-factory-failure")
        adapter=session.broker.adapters["delegate_subagent"]
        outcome=adapter.invoke(ToolInvocation(attempt_id="child-factory-failure",tool_id="delegate_subagent",args_digest="d",args={"brief":{"objective":"inspect"}}))
        assert outcome.outcome_unknown and adapter.last_child_close_result.closed
        assert adapter.last_parent_settlement.outcome_certainty=="known"
        assert session.core.budget_view()["occupied"]["requests"]==0
    finally:session.close()

def test_child_unknown_model_usage_keeps_slice_and_closes_owned_handles(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.native_child import NativeChildConfig
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec,RateLimitProfile
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    class FailedTransport:
        def send(self,request,*,timeout_s):raise RuntimeError("response vanished after dispatch")
        def cancel(self):self.cancelled=True
    transport=FailedTransport();models=[]
    def factory(**_):
        model=NativeModelAdapter(ProviderSpec(provider_id="child",model="offline",base_url="https://example.invalid/v1",api_key_env="UNUSED",
            rate_limit=RateLimitProfile(max_retries=0)),transport=transport,credential_resolver=lambda _:"")
        models.append(model);return model
    config=NativeChildConfig(model_factory=factory,aggregate_bounds=ResourceBounds(requests=2,tool_calls=2,tokens=100,output_bytes=200000,wall_seconds=120),
        model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=8192,wall_seconds=30),tool_call_bounds=bounds())
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",
        native_host_config=host,tool_call_bounds=bounds(),permission_profile=profile,use_workspace_catalogue=True,native_child_config=config)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="child-unknown-usage")
        adapter=session.broker.adapters["delegate_subagent"]
        outcome=adapter.invoke(ToolInvocation(attempt_id="child-unknown-usage",tool_id="delegate_subagent",args_digest="d",args={"brief":{"objective":"inspect"}}))
        assert outcome.outcome_unknown and adapter.last_child_close_error
        assert adapter.last_parent_settlement is None
        assert session.core.budget_view()["occupied"]["requests"]>0
        assert models[0]._cancelled.is_set() and transport.cancelled
        import sqlite3
        with pytest.raises(sqlite3.ProgrammingError):adapter.last_child_log._conn.execute("SELECT 1")
    finally:session.close()

def test_child_model_request_limit_stops_parent_without_accepting_done(tmp_path,monkeypatch):
    from test_upg2_native_model_v2 import Transport,reply
    from zonghe_runtime.runtime.native_child import NativeChildConfig
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec,RateLimitProfile
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    host_data=__import__("json").loads(host.read_text(encoding="utf-8"));host_data["tool_effects"]["delegate_subagent"]="PURE_READ"
    host.write_text(__import__("json").dumps(host_data),encoding="utf-8")
    parent_transport=Transport([reply("chat_completions",calls=(("delegate_subagent",{"brief":{"objective":"inspect notes.txt"}}),)),
        reply("chat_completions",text="must not be reached")])
    parent_model=NativeModelAdapter(ProviderSpec(provider_id="parent",model="offline",base_url="https://example.invalid/v1",api_key_env="UNUSED",
        rate_limit=RateLimitProfile(max_retries=0)),transport=parent_transport,credential_resolver=lambda _:"")
    child_transport=Transport([reply("chat_completions",text="DONE",calls=(("read_file",{"path":"notes.txt"}),))])
    def child_factory(**_context):
        return NativeModelAdapter(ProviderSpec(provider_id="child",model="offline",base_url="https://example.invalid/v1",api_key_env="UNUSED",
            rate_limit=RateLimitProfile(max_retries=0)),transport=child_transport,credential_resolver=lambda _:"")
    child_config=NativeChildConfig(model_factory=child_factory,max_model_requests=1,max_actions=1,
        aggregate_bounds=ResourceBounds(requests=1,tool_calls=1,tokens=100,output_bytes=100000,wall_seconds=60),
        model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=8192,wall_seconds=30),tool_call_bounds=bounds())
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",
        native_host_config=host,tool_call_bounds=bounds(),model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=8192,wall_seconds=30),
        model=parent_model,permission_profile=profile,use_workspace_catalogue=True,native_child_config=child_config)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="parent-child-over-budget")
        result=session.execute_loop()
        child=session.broker.adapters["delegate_subagent"]
        assert result.termination_reason=="UNKNOWN_ACTION_REQUIRES_REVIEW"
        assert len(parent_transport.requests)==1 and len(child_transport.requests)==1
        assert len(session.broker.adapters["read_file"].invocations)==1
        assert child.last_child_close_result.closed and child.last_parent_settlement.outcome_certainty=="known"
    finally:session.close()

def test_parent_cancel_reaches_inflight_child_and_keeps_usage_unknown(tmp_path,monkeypatch):
    import threading
    from test_upg2_native_model_v2 import Transport,reply
    from zonghe_runtime.runtime.native_child import NativeChildConfig
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec,RateLimitProfile
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    host_data=__import__("json").loads(host.read_text(encoding="utf-8"));host_data["tool_effects"]["delegate_subagent"]="PURE_READ"
    host.write_text(__import__("json").dumps(host_data),encoding="utf-8")
    parent_transport=Transport([reply("chat_completions",calls=(("delegate_subagent",{"brief":{"objective":"inspect notes.txt"}}),)),
        reply("chat_completions",text="must not be reached")])
    parent_model=NativeModelAdapter(ProviderSpec(provider_id="parent",model="offline",base_url="https://example.invalid/v1",api_key_env="UNUSED",
        rate_limit=RateLimitProfile(max_retries=0)),transport=parent_transport,credential_resolver=lambda _:"")
    class BlockingTransport:
        def __init__(self):self.started=threading.Event();self.cancelled=threading.Event()
        def send(self,request,*,timeout_s):
            self.started.set()
            if not self.cancelled.wait(10):raise TimeoutError("test request was not cancelled")
            raise RuntimeError("cancelled in-flight response")
        def cancel(self):self.cancelled.set()
    child_transport=BlockingTransport();child_models=[]
    def child_factory(**_context):
        model=NativeModelAdapter(ProviderSpec(provider_id="child",model="offline",base_url="https://example.invalid/v1",api_key_env="UNUSED",
            rate_limit=RateLimitProfile(max_retries=0)),transport=child_transport,credential_resolver=lambda _:"")
        child_models.append(model);return model
    child_config=NativeChildConfig(model_factory=child_factory,
        aggregate_bounds=ResourceBounds(requests=2,tool_calls=2,tokens=100,output_bytes=200000,wall_seconds=120),
        model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=8192,wall_seconds=30),tool_call_bounds=bounds())
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",
        native_host_config=host,tool_call_bounds=bounds(),model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=8192,wall_seconds=30),
        model=parent_model,permission_profile=profile,use_workspace_catalogue=True,native_child_config=child_config)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="parent-child-cancel")
        cancel_started=[]
        def cancel_when_child_is_live():
            if child_transport.started.wait(30):
                cancel_started.append(True);session.signal_cancel()
            else:cancel_started.append(False)
        cancel_thread=threading.Thread(target=cancel_when_child_is_live,daemon=True)
        cancel_thread.start()
        result=session.execute_loop()
        cancel_thread.join(timeout=2)
        assert cancel_started==[True]
        child=session.broker.adapters["delegate_subagent"]
        assert child_transport.cancelled.is_set() and child_models[0]._cancelled.is_set()
        # The cancel reached the inflight child and won: the loop truthfully reports USER_CANCEL.
        # (An earlier expectation named UNKNOWN_ACTION_REQUIRES_REVIEW; that is a different stop
        # path and claiming it here would misreport why the run ended.) What must hold, and does,
        # is the safety property the test is named for -- the child usage is NOT settled as known:
        # the child slice failed to close cleanly and the parent settlement was never produced.
        assert result.termination_reason=="USER_CANCEL"
        assert result.outcome.value!="RESPONSE_ENDED"
        assert len(parent_transport.requests)==1
        assert child.last_child_close_error and child.last_parent_settlement is None
        assert child.last_child_log.path.exists()
    finally:session.close()

def test_child_log_prevents_replay_after_runtime_session_reopens(tmp_path,monkeypatch):
    from test_upg2_native_model_v2 import Transport,reply
    from zonghe_runtime.runtime.native_child import NativeChildConfig,NativeChildAdapter
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec,RateLimitProfile
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    child_transport=Transport([reply("chat_completions",text="child observation")])
    factory_calls=[]
    def child_factory(**_context):
        factory_calls.append(1)
        return NativeModelAdapter(ProviderSpec(provider_id="child",model="offline",base_url="https://example.invalid/v1",api_key_env="UNUSED",
            rate_limit=RateLimitProfile(max_retries=0)),transport=child_transport,credential_resolver=lambda _:"")
    config=NativeChildConfig(model_factory=child_factory,
        aggregate_bounds=ResourceBounds(requests=2,tool_calls=2,tokens=100,output_bytes=200000,wall_seconds=120),
        model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=8192,wall_seconds=30),tool_call_bounds=bounds())
    kwargs=dict(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",
        native_host_config=host,tool_call_bounds=bounds(),permission_profile=profile,use_workspace_catalogue=True,native_child_config=config)
    first=RuntimeSession(**kwargs)
    invocation=ToolInvocation(attempt_id="same-parent-delegate-attempt",tool_id="delegate_subagent",args_digest="d",args={"brief":{"objective":"inspect"}})
    try:
        first.open(spec_ref="T-NATIVE-SESSION",idempotency_key="child-restart-same-run")
        parent_run_id=first.run_id
        initial=NativeChildAdapter(session=first,config=config).invoke(invocation)
        assert not initial.outcome_unknown and len(child_transport.requests)==1
    finally:first.close()
    second=RuntimeSession(**kwargs)
    try:
        second.open(spec_ref="T-NATIVE-SESSION",idempotency_key="child-restart-same-run")
        assert second.run_id==parent_run_id
        replay=NativeChildAdapter(session=second,config=config).invoke(invocation)
        assert replay.outcome_unknown
        assert len(child_transport.requests)==1 and len(factory_calls)==1
    finally:second.close()

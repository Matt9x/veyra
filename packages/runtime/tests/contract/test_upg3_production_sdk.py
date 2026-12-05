import json
import os
import sys
import threading
import time
import pytest
from test_upg1_session_v05_composition import native_files,bounds,CORE,RUNTIME
from zonghe_runtime.runtime.session import RuntimeSession
from zonghe_runtime.runtime.loop import RuntimeLoop


def test_real_sdk_callbacks_use_core_budget_authorization_and_settlement(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.sdk import SDKCallbackConfig
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",native_host_config=host,
        tool_call_bounds=bounds(),permission_profile=profile,use_workspace_catalogue=True,sdk_config=SDKCallbackConfig(bounds=bounds(),max_callbacks=1))
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="sdk-callback")
        session._last_loop=RuntimeLoop(core=session.core,adapter=session.model,broker=session.broker,artifacts=session.artifacts)
        session._last_loop.core_named_criteria=()
        session._last_loop.core_settlement_refs=[]
        channel=session.create_sdk_channel("outer-trusted-invocation")
        assert channel.call("read_file",{"path":"notes.txt"}).status=="RETURNED"
        assert channel.call("read_file",{"path":"notes.txt"}).status=="REFUSED"
        assert len(session.broker.adapters["read_file"].invocations)==1
        occupied=session.core.budget_view()["occupied"]
        assert occupied["tool_calls"]==1 and occupied["requests"]==0
        assert session.core._tool_budgets["outer-trusted-invocation:sdk:1"].action_class=="sdk_callback"
        assert any("SDK_CALLBACK" in e.entry.detail for e in session.log.entries)
    finally:session.close()

def test_sdk_callback_attempt_limit_counts_core_refusals(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.sdk import SDKCallbackConfig
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",native_host_config=host,
        tool_call_bounds=bounds(),permission_profile=profile,use_workspace_catalogue=True,sdk_config=SDKCallbackConfig(bounds=bounds(),max_callbacks=1))
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="sdk-refused-callback-limit")
        session._last_loop=RuntimeLoop(core=session.core,adapter=session.model,broker=session.broker,artifacts=session.artifacts)
        session._last_loop.core_named_criteria=()
        session._last_loop.core_settlement_refs=[]
        channel=session.create_sdk_channel("outer-trusted-invocation")
        assert channel.call("read_file",{}).status=="REFUSED"
        assert channel.call("read_file",{"path":"notes.txt"}).reason=="CALLBACK_LIMIT"
        assert not session.broker.adapters["read_file"].invocations
    finally:session.close()

def test_sdk_process_cannot_continue_after_real_core_callback_refusal(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.sdk import SDKCallbackConfig,SDKRunCodeAdapter
    from zonghe_runtime.runtime.tools import ToolInvocation
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",native_host_config=host,
        tool_call_bounds=bounds(),permission_profile=profile,use_workspace_catalogue=True,sdk_config=SDKCallbackConfig(bounds=bounds(),max_callbacks=4))
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="sdk-process-callback-refusal")
        session._last_loop=RuntimeLoop(core=session.core,adapter=session.model,broker=session.broker,artifacts=session.artifacts)
        session._last_loop.core_named_criteria=()
        session._last_loop.core_settlement_refs=[]
        channels=[]
        def callback_factory(invocation):
            channel=session.create_sdk_channel(invocation.attempt_id)
            channels.append(channel)
            return channel
        adapter=SDKRunCodeAdapter(workspace_root=ws,callback_factory=callback_factory)
        code=("try: sdk.call('read_file', {})\nexcept Exception: pass\n"
            "try: sdk.call('read_file', {'path':'notes.txt'})\nexcept Exception: pass\nprint('continued')")
        outcome=adapter.invoke(ToolInvocation(attempt_id="sdk-process-refusal",tool_id="run_code",args_digest="d",args={"code":code}))
        assert outcome.outcome_unknown and len(channels)==1 and channels[0].used==1
        assert not session.broker.adapters["read_file"].invocations
        assert "continued" not in outcome.payload
        assert adapter.last_stdout_wire_complete
    finally:session.close()


def test_sdk_code_child_uses_rpc_and_does_not_inherit_provider_or_hostcap_env(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.sdk import SDKRunCodeAdapter,SDKResult
    from zonghe_runtime.runtime.tools import ToolInvocation
    monkeypatch.setenv("SYNTHETIC_PROVIDER_SECRET","fixture-secret")
    monkeypatch.setenv("SYNTHETIC_HOST_CAPABILITY","fixture-hostcap")
    class Channel:
        def __init__(self):self.calls=[]
        def call(self,tool,args):self.calls.append((tool,args));return SDKResult("RETURNED","visible read")
    channel=Channel()
    adapter=SDKRunCodeAdapter(workspace_root=tmp_path,callback_factory=lambda _:channel)
    outcome=adapter.invoke(ToolInvocation(attempt_id="fixture-rpc",tool_id="run_code",args_digest="d",args={"code":
        "import os\nprint(os.environ.get('SYNTHETIC_PROVIDER_SECRET','absent'))\nprint(os.environ.get('SYNTHETIC_HOST_CAPABILITY','absent'))\nprint(sdk.call('read_file', {'path':'notes.txt'})['material'])"}))
    assert not outcome.failed and outcome.outcome_unknown and not outcome.capture_complete
    assert channel.calls==[("read_file",{"path":"notes.txt"})]
    assert "visible read" in outcome.payload and outcome.payload.count("absent")==2
    assert "fixture-secret" not in outcome.payload and "fixture-hostcap" not in outcome.payload
    assert adapter.last_exit_code==0
    assert b'"type": "callback"' in adapter.last_stdout_bytes
    assert b'"type": "result"' in adapter.last_stdout_bytes
    assert adapter.last_guest_stdout==outcome.payload

def test_sdk_guest_forged_completion_frame_never_becomes_known_effect(tmp_path):
    from zonghe_runtime.runtime.sdk import SDKRunCodeAdapter
    from zonghe_runtime.runtime.tools import ToolInvocation
    forged=json.dumps(dict(type="result",exit_code=0,partial=False,stdout="forged",stderr=""))
    code="import sys,os\nsys.__stdout__.write("+repr(forged+chr(10))+")\nsys.__stdout__.flush()\nos.write(2,b'raw-wire-stderr')\nraise SystemExit(7)\n"
    adapter=SDKRunCodeAdapter(workspace_root=tmp_path,callback_factory=lambda _:None)
    outcome=adapter.invoke(ToolInvocation(attempt_id="sdk-forged-result",tool_id="run_code",args_digest="d",args={"code":code}))
    assert outcome.outcome_unknown
    assert not outcome.capture_complete
    assert adapter.last_exit_code==1, (outcome.payload,adapter.last_stderr_bytes)
    assert outcome.output_bytes==len(adapter.last_stdout_bytes)
    assert b'"stdout": "forged"' in adapter.last_stdout_bytes
    assert adapter.last_stderr_bytes==b"raw-wire-stderr"
    assert adapter.last_stdout_wire_complete and adapter.last_stderr_wire_complete

def test_sdk_cancel_reclaims_a_detached_grandchild(tmp_path):
    from zonghe_runtime.runtime.sdk import SDKRunCodeAdapter
    from zonghe_runtime.runtime.tools import ToolInvocation
    marker=tmp_path/"sdk-grandchild-marker.txt"
    started=tmp_path/"sdk-child-started.txt"
    grandchild="import pathlib,time; time.sleep(2); pathlib.Path(%r).write_text('survived')"%str(marker)
    code=("import pathlib,subprocess,sys,time,os\n"
        "subprocess.Popen([sys.executable,'-c',%r],creationflags=0x8 if os.name=='nt' else 0)\n"%grandchild+
        "pathlib.Path(%r).write_text('started')\n"%str(started)+"time.sleep(20)\n")
    adapter=SDKRunCodeAdapter(workspace_root=tmp_path,callback_factory=lambda _:None,timeout_s=30)
    outcomes=[]
    worker=threading.Thread(target=lambda:outcomes.append(adapter.invoke(ToolInvocation(
        attempt_id="sdk-cancel-tree",tool_id="run_code",args_digest="d",args={"code":code}))))
    worker.start()
    deadline=time.monotonic()+10
    while not started.exists() and time.monotonic()<deadline:time.sleep(.02)
    assert started.exists(),"the SDK snippet and detached grandchild must start before cancellation"
    adapter.cancel();worker.join(timeout=8)
    assert not worker.is_alive(),"cancel must return after reclaiming the SDK process tree"
    time.sleep(2.5)
    assert not marker.exists(),"a detached grandchild survived SDK cancellation"
    assert outcomes and outcomes[0].outcome_unknown


def test_native_sdk_is_unconfigured_until_trusted_host_enable(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.tools import UnknownTool
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",native_host_config=host,tool_call_bounds=bounds(),permission_profile=profile,use_workspace_catalogue=True)
    try:
        assert not session.model_manifest().get("run_code").callable_now
        assert not session.model_manifest().get("delegate_subagent").callable_now
        with pytest.raises(UnknownTool):session.registry.get("run_code")
        with pytest.raises(UnknownTool):session.registry.get("delegate_subagent")
    finally:session.close()

def test_native_run_code_requires_core_command_authorization(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.sdk import SDKCallbackConfig
    from zonghe_runtime.runtime.action import ActionProposal
    from zonghe_runtime.runtime.tool_args import ToolCallArgs,args_digest_of
    from zonghe_runtime.runtime.tool_contracts import ToolEffectClass
    from zonghe_runtime.runtime.real_core_client_v05 import CoreV05Refused
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    host_data=json.loads(host.read_text(encoding="utf-8"))
    host_data["tool_effects"]["run_code"]=ToolEffectClass.NON_IDEMPOTENT_COMMAND.value
    host.write_text(json.dumps(host_data),encoding="utf-8")
    config=SDKCallbackConfig(bounds=bounds())
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",native_host_config=host,
        tool_call_bounds=bounds(),permission_profile=profile,use_workspace_catalogue=True,sdk_config=config)
    marker=ws/"unauthorized-sdk-effect.txt"
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="sdk-command-authorization")
        descriptor=session.model_manifest().get("run_code")
        assert descriptor.callable_now and descriptor.effect_class is ToolEffectClass.NON_IDEMPOTENT_COMMAND
        args={"code":"from pathlib import Path; Path(%r).write_text('ran')"%str(marker)}
        with pytest.raises(CoreV05Refused,match="CAPABILITY_EXPANSION"):
            session.broker.dispatch(proposal=ActionProposal(tool_id="run_code",args_digest=args_digest_of(args),call=ToolCallArgs(args=args)),
                attempt_id="sdk-command-attempt",invocation_id="sdk-command-invocation",authority_epoch=session._epoch,
                log=session.log,wall_time=1.0)
        assert not session.broker.adapters["run_code"].invocations and not marker.exists()
    finally:session.close()

def test_parent_v2_sdk_action_settles_core_callback_then_stops_unknown(tmp_path,monkeypatch):
    from test_upg2_native_model_v2 import Transport,reply
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.providers import ProviderSpec,RateLimitProfile
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    from zonghe_runtime.runtime.sdk import SDKCallbackConfig
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    host_data=json.loads(host.read_text(encoding="utf-8"))
    host_data["capabilities"].append("command")
    host_data["tool_effects"]["run_code"]="NON_IDEMPOTENT_COMMAND"
    host.write_text(json.dumps(host_data),encoding="utf-8")
    policy=json.loads(profile.read_text(encoding="utf-8"))
    policy["rules"].append({"capabilities":["command"],"authorization":"allow"})
    profile.write_text(json.dumps(policy),encoding="utf-8")
    parent_transport=Transport([reply("chat_completions",calls=(("run_code",{"code":"print(sdk.call('read_file', {'path':'notes.txt'})['material'])"}),)),
        reply("chat_completions",text="must not be reached")])
    parent_model=NativeModelAdapter(ProviderSpec(provider_id="parent-sdk",model="offline",base_url="https://example.invalid/v1",api_key_env="UNUSED",
        rate_limit=RateLimitProfile(max_retries=0)),transport=parent_transport,credential_resolver=lambda _:"")
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",
        native_host_config=host,tool_call_bounds=bounds(),model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=8192,wall_seconds=30),
        model=parent_model,permission_profile=profile,use_workspace_catalogue=True,
        sdk_config=SDKCallbackConfig(bounds=ResourceBounds(requests=0,tool_calls=1,tokens=0,output_bytes=8192,wall_seconds=10),max_callbacks=2))
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="parent-v2-sdk")
        waiting = session.execute_loop()
        assert waiting.outcome.value == "ASKED_HUMAN"
        assert not session.broker.adapters["run_code"].invocations
        ticket, = session.core.list_approvals()
        assert ticket.status == "PENDING" and "code" in ticket.actual_args
        assert session.core.host_decide_approval(ticket.request_id, decision="allow").status == "ALLOWED"
        result=session.execute_loop()
        assert result.outcome.value!="RESPONSE_ENDED" and result.core_decision is None
        assert len(parent_transport.requests)==1
        assert len(session.broker.adapters["run_code"].invocations)==1
        assert len(session.broker.adapters["read_file"].invocations)==1
        callback_id=session.broker.adapters["read_file"].invocations[0].attempt_id.removesuffix(":attempt")
        callback=session.core._tool_budgets[callback_id]
        assert callback.action_class=="sdk_callback"
        assert any("UNKNOWN_ACTION_REQUIRES_REVIEW" in entry.entry.detail for entry in session.log.entries)
    finally:session.close()

import pytest
from pathlib import Path
from test_upg1_session_v05_composition import native_files,bounds,CORE,RUNTIME
from zonghe_runtime.runtime.session import RuntimeSession
from zonghe_runtime.runtime.action import ActionProposal
from zonghe_runtime.runtime.tool_args import ToolCallArgs,args_digest_of
from zonghe_runtime.runtime.loop import RuntimeLoop
from zonghe_runtime.runtime.adapter import ScriptedModelAdapter


def test_real_peer_tool_admission_and_settlement_share_session_budget(tmp_path,monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",native_host_config=host,tool_call_bounds=bounds(),permission_profile=profile,use_workspace_catalogue=True)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="tool-budget")
        before=session.core.budget_view()
        args={"path":"notes.txt"}
        dispatch=session.broker.dispatch(proposal=ActionProposal(tool_id="read_file",args_digest=args_digest_of(args),call=ToolCallArgs(args=args)),
            attempt_id="tool-budget",invocation_id="tool-inv",authority_epoch=session._epoch,log=session.log,wall_time=0)
        assert not dispatch.refused_before_start
        assert "native note" in dispatch.observation.payload
        loop=RuntimeLoop(core=session.core,adapter=ScriptedModelAdapter([]),broker=session.broker)
        loop.core_named_criteria=()
        loop._settle_to_core(dispatch,invocation_id="tool-inv",epoch=session._epoch,log=session.log,wall_time=0)
        assert session.core._effect_results["tool-inv"]["settlement_state"]=="SETTLED"
        assert session.core._effect_results["tool-inv"]["outcome"]=="not_applied"
        assert session.core._effect_results["tool-inv"]["locators"]==[]
        after=session.core.budget_view()
        assert after["occupied"]["output_bytes"] == len(dispatch.observation.payload.encode("utf-8"))
        assert dispatch.measured_usage["tool_calls"]==1
    finally:session.close()


def test_known_write_settles_output_budget_only_after_real_core_settlement(tmp_path,monkeypatch):
    import json
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    from veritas.authority import TaskDraft

    config = json.loads(host.read_text())
    config["capabilities"].append("write")
    config["tool_effects"]["apply_patch"] = "RECONCILABLE_WRITE"
    draft = config["draft"]
    draft["user_intent"] = "Replace notes.txt with the approved text"
    draft["request"] = {"value": draft["user_intent"], "origin": "user"}
    draft["allowed_paths"] = [{"value": "notes.txt", "origin": "user"}]
    config["confirmation"] = {
        "confirmation_id": "edit-notes-confirmed",
        "draft_digest": TaskDraft.model_validate(draft).digest(),
        "confirmed_by": "offline-fixture-owner",
        "confirmed_by_user": True,
    }
    host.write_text(json.dumps(config), encoding="utf-8")
    profile.write_text(json.dumps({"policy_version":"v2","rules":[{"capabilities":["read","write"],"authorization":"allow"}]}),encoding="utf-8")
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",native_host_config=host,tool_call_bounds=bounds(),permission_profile=profile,use_workspace_catalogue=True)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="known-tool-budget")
        args={"op":"replace","path":"notes.txt","content":"changed by real authorized adapter"}
        dispatch=session.broker.dispatch(proposal=ActionProposal(tool_id="apply_patch",args_digest=args_digest_of(args),call=ToolCallArgs(args=args)),
            attempt_id="write-budget",invocation_id="write-inv",authority_epoch=session._epoch,log=session.log,wall_time=0)
        assert not dispatch.refused_before_start
        assert (ws/"notes.txt").read_text()==args["content"]
        assert session.core.budget_view()["occupied"]["output_bytes"]==bounds().output_bytes
        loop=RuntimeLoop(core=session.core,adapter=ScriptedModelAdapter([]),broker=session.broker)
        loop.core_named_criteria=()
        loop._settle_to_core(dispatch,invocation_id="write-inv",epoch=session._epoch,log=session.log,wall_time=0)
        assert session.core._effect_results["write-inv"]["settlement_state"]=="SETTLED"
        assert session.core.budget_view()["occupied"]["output_bytes"]==dispatch.measured_usage["output_bytes"]
    finally:session.close()


def test_budget_refusal_precedes_real_tool_invocation(tmp_path,monkeypatch):
    import json
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    config=json.loads(host.read_text());config["budget"]["tool_calls"]=0;host.write_text(json.dumps(config),encoding="utf-8")
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",native_host_config=host,tool_call_bounds=bounds(),permission_profile=profile,use_workspace_catalogue=True)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="budget-refusal")
        args={"path":"notes.txt"};adapter=session.broker.adapters["read_file"]
        result=session.broker.dispatch(proposal=ActionProposal(tool_id="read_file",args_digest=args_digest_of(args),call=ToolCallArgs(args=args)),
            attempt_id="refused-budget",invocation_id="refused-inv",authority_epoch=session._epoch,log=session.log,wall_time=0)
        assert result.refused_before_start and "BUDGET_EXHAUSTED" in result.refusal_reason
        assert not adapter.invocations
        assert session.core.budget_view()["occupied"]["tool_calls"]==0
    finally:session.close()


def test_read_file_capture_is_bounded_and_hashes_raw_bytes(tmp_path,monkeypatch):
    import hashlib
    from zonghe_runtime.runtime.workspace_tool_family import ReadFileAdapter,MAX_READ_BYTES
    from zonghe_runtime.runtime.tools import ToolInvocation
    path=tmp_path/"large.txt";path.write_bytes(b"a"*(MAX_READ_BYTES+9))
    original=Path.open;sizes=[]
    class Reader:
        def __init__(self,stream):self.stream=stream
        def __enter__(self):return self
        def __exit__(self,*args):self.stream.close()
        def read(self,size=-1):sizes.append(size);return self.stream.read(size)
    def opened(self,*args,**kwargs):
        stream=original(self,*args,**kwargs)
        return Reader(stream) if self==path and args and args[0]=="rb" else stream
    monkeypatch.setattr(Path,"open",opened)
    outcome=ReadFileAdapter(workspace_root=tmp_path).invoke(ToolInvocation(attempt_id="large",tool_id="read_file",args_digest="a",args={"path":"large.txt"}))
    assert sizes==[MAX_READ_BYTES+1]
    assert outcome.capture_complete is False
    assert outcome.output_bytes==MAX_READ_BYTES
    assert outcome.output_digest==hashlib.sha256(b"a"*MAX_READ_BYTES).hexdigest()


def test_invalid_utf8_is_not_complete_read_evidence(tmp_path):
    import hashlib
    from zonghe_runtime.runtime.workspace_tool_family import ReadFileAdapter
    from zonghe_runtime.runtime.tools import ToolInvocation
    data=b"bad\xff";(tmp_path/"bad.txt").write_bytes(data)
    result=ReadFileAdapter(workspace_root=tmp_path).invoke(ToolInvocation(attempt_id="bad",tool_id="read_file",args_digest="b",args={"path":"bad.txt"}))
    assert result.failed and "INVALID_UTF8" in result.payload
    assert result.capture_complete is False
    assert result.output_bytes==len(data)
    assert result.output_digest==hashlib.sha256(data).hexdigest()


def test_native_local_pregrant_cannot_bypass_real_core_policy(tmp_path,monkeypatch):
    import json
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    profile.write_text(json.dumps({
        "policy_version": "v2",
        "rules": [{"capabilities": ["read"], "authorization": "forbidden"}],
    }), encoding="utf-8")
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",native_host_config=host,tool_call_bounds=bounds(),permission_profile=profile,use_workspace_catalogue=True)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="pregrant-core")
        args={"path":"notes.txt"};digest=args_digest_of(args)
        session.approvals.record("read_file",digest,"allow-once")
        result=session.broker.dispatch(proposal=ActionProposal(tool_id="read_file",args_digest=digest,call=ToolCallArgs(args=args)),
            attempt_id="pregrant",invocation_id="pregrant-inv",authority_epoch=session._epoch,log=session.log,wall_time=0)
        assert result.refused_before_start and "DENY" in result.refusal_reason
        assert not session.broker.adapters["read_file"].invocations
    finally:session.close()


@pytest.mark.parametrize("capture_mode",["missing","partial"])
def test_read_capture_unknown_does_not_refund_real_core_budget(tmp_path,monkeypatch,capture_mode):
    from dataclasses import replace
    from zonghe_runtime.runtime.workspace_tool_family import MAX_READ_BYTES
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    limit=ResourceBounds(requests=0,tool_calls=1,tokens=0,output_bytes=MAX_READ_BYTES+100,wall_seconds=30)
    if capture_mode=="partial":(ws/"notes.txt").write_bytes(b"x"*(MAX_READ_BYTES+9))
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",native_host_config=host,tool_call_bounds=limit,permission_profile=profile,use_workspace_catalogue=True)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="unknown-read")
        args={"path":"notes.txt"}
        dispatch=session.broker.dispatch(proposal=ActionProposal(tool_id="read_file",args_digest=args_digest_of(args),call=ToolCallArgs(args=args)),
            attempt_id="unknown-read",invocation_id="unknown-read-inv",authority_epoch=session._epoch,log=session.log,wall_time=0)
        if capture_mode=="missing":dispatch=replace(dispatch,read_result=None)
        else:assert dispatch.read_result["capture_complete"] is False
        loop=RuntimeLoop(core=session.core,adapter=ScriptedModelAdapter([]),broker=session.broker);loop.core_named_criteria=()
        loop._settle_to_core(dispatch,invocation_id="unknown-read-inv",epoch=session._epoch,log=session.log,wall_time=0)
        assert session.core.budget_view()["occupied"]["output_bytes"]==limit.output_bytes
        assert session.core.budget_view()["occupied"]["tool_calls"]==1
    finally:session.close()

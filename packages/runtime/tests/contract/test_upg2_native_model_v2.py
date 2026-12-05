import json
from pathlib import Path
import pytest
from test_upg1_session_v05_composition import native_files,bounds,CORE,RUNTIME
from zonghe_runtime.runtime.providers import ProviderSpec,RateLimitProfile
from zonghe_runtime.runtime.provider_transport import HttpResponse,StreamResponse
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
from zonghe_runtime.runtime.session import RuntimeSession

PROTOCOLS=("chat_completions","anthropic_messages","openai_responses")

def reply(protocol,*,text="done",calls=()):
    if protocol=="chat_completions":
        message={"role":"assistant","content":text}
        if calls:message["tool_calls"]=[{"id":"c%d"%i,"type":"function","function":{"name":name,"arguments":json.dumps(args)}} for i,(name,args) in enumerate(calls)]
        return {"choices":[{"message":message,"finish_reason":"tool_calls" if calls else "stop"}],"usage":{"prompt_tokens":7,"completion_tokens":3}}
    if protocol=="anthropic_messages":
        content=[{"type":"text","text":text}]+[{"type":"tool_use","id":"c%d"%i,"name":name,"input":args} for i,(name,args) in enumerate(calls)]
        return {"id":"m","type":"message","content":content,"stop_reason":"tool_use" if calls else "end_turn","usage":{"input_tokens":7,"output_tokens":3}}
    output=[{"type":"message","role":"assistant","content":[{"type":"output_text","text":text}]}]+[{"type":"function_call","id":"i%d"%i,"call_id":"c%d"%i,"name":name,"arguments":json.dumps(args)} for i,(name,args) in enumerate(calls)]
    return {"id":"r","status":"completed","output":output,"usage":{"input_tokens":7,"output_tokens":3}}

class Transport:
    def __init__(self,replies):self.replies=list(replies);self.requests=[]
    def send(self,request,*,timeout_s):
        self.requests.append(request)
        return HttpResponse(200,{},json.dumps(self.replies.pop(0)).encode())


def make_session(tmp_path,protocol,transport,*,streaming=False,on_presentation=None,admitted=False,artifact_root=False,raw_spec=False):
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    ws,host,profile=native_files(tmp_path)
    if admitted or artifact_root or raw_spec:
        value=json.loads(host.read_text(encoding="utf-8"))
        if admitted:
            value.pop("spec_ref", None)
        if raw_spec:
            # The pre-admission route: one raw spec_ref, no draft, no admission id.
            raw={"task_id":"T-NATIVE-SESSION","spec_version":2,"repo_root":str(ws),"request":"inspect note","allowed_paths":["."],
                "success_conditions":[{"criterion_id":"C-1","description":"review","evidence_method":"human_review"}]}
            specpath=ws/"raw-spec.json";specpath.write_text(json.dumps(raw),encoding="utf-8")
            value.pop("draft",None)
            value["spec_ref"]=str(specpath)
        value["artifact_root"]=str(tmp_path/"state"/"artifacts")
        (tmp_path/"state"/"artifacts").mkdir(parents=True,exist_ok=True)
        if admitted:
            value["draft"]=dict(draft_id="explicit-v3-fixture",schema_version=3,user_intent="Read the two notes",
                request=dict(value="Read the two notes",origin="user",source_text="Read the two notes"),repo_root=str(ws),
                success_conditions=[dict(value=dict(criterion_id="review",description="Owner reviews the output",evidence_method="human_review"),origin="trusted_template",source_text="explicit human fixture")],
                allowed_paths=[dict(value=".",origin="trusted_template",source_text="fixture workspace")],verification_plan=[],supersedes_revision=None)
        host.write_text(json.dumps(value),encoding="utf-8")
    (ws/"one.txt").write_text("one",encoding="utf-8");(ws/"two.txt").write_text("two",encoding="utf-8")
    spec=ProviderSpec(provider_id="native-v2",model="offline",base_url="https://example.invalid/v1",api_key_env="UNUSED",streaming=streaming,rate_limit=RateLimitProfile(max_retries=0))
    model=NativeModelAdapter(spec,protocol=protocol,transport=transport,credential_resolver=lambda _spec:"",on_presentation=on_presentation)
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",native_host_config=host,
        tool_call_bounds=bounds(),model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=8192,wall_seconds=30),model=model,permission_profile=profile,use_workspace_catalogue=True)
    return session

@pytest.mark.parametrize("protocol",PROTOCOLS)
def test_complete_two_action_batch_executes_all_once_and_plain_response_ends(tmp_path,monkeypatch,protocol):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    transport=Transport([reply(protocol,text="Reading",calls=(("read_file",{"path":"one.txt"}),("read_file",{"path":"two.txt"}))),reply(protocol,text="both read")])
    session=make_session(tmp_path,protocol,transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="v2-batch")
        result=session.execute_loop()
        assert result.outcome.value=="RESPONSE_ENDED" and result.core_decision is None
        assert result.public_text=="both read"
        assert session.last_run_snapshot.public_text=="both read"
        assert session.last_run_snapshot.response_artifact_id
        assert len(transport.requests)==2
        assert len(session.broker.adapters["read_file"].invocations)==2
        occupied=session.core.budget_view()["occupied"]
        assert occupied["requests"]==2 and occupied["tool_calls"]==2 and occupied["tokens"]==20
    finally:session.close()


def test_request_input_control_is_formal_and_exclusive(tmp_path,monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    transport=Transport([reply("chat_completions",text="",calls=(("request_input",{"question":"which file?"}),))])
    session=make_session(tmp_path,"chat_completions",transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="v2-question")
        result=session.execute_loop()
        assert result.outcome.value=="ASKED_HUMAN"
        assert session.last_run_snapshot.user_question=="which file?"
        assert session.last_run_snapshot.question_id
        assert not session.broker.adapters["read_file"].invocations
    finally:session.close()


def stream_reply(protocol,*,text="done",calls=(),terminal=True):
    events=[]
    if protocol=="chat_completions":
        events.append({"choices":[{"index":0,"delta":{"content":text,"reasoning_content":"private-marker"}}]})
        for i,(name,args) in enumerate(calls):
            raw=json.dumps(args)
            events.append({"choices":[{"index":0,"delta":{"tool_calls":[{"index":i,"id":"c%d"%i,"function":{"name":name,"arguments":raw[:len(raw)//2]}}]}}]})
            events.append({"choices":[{"index":0,"delta":{"tool_calls":[{"index":i,"function":{"arguments":raw[len(raw)//2:]}}]}}]})
        events.append({"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls" if calls else "stop"}],"usage":{"prompt_tokens":7,"completion_tokens":3}})
    elif protocol=="anthropic_messages":
        events=[{"type":"message_start","message":{"usage":{"input_tokens":7}}},
            {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"private-marker"}},
            {"type":"content_block_stop","index":0},
            {"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}},
            {"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":text}},
            {"type":"content_block_stop","index":1}]
        for i,(name,args) in enumerate(calls,2):
            events.extend([{"type":"content_block_start","index":i,"content_block":{"type":"tool_use","id":"c%d"%i,"name":name,"input":{}}},
                {"type":"content_block_delta","index":i,"delta":{"type":"input_json_delta","partial_json":json.dumps(args)}},
                {"type":"content_block_stop","index":i}])
        events.append({"type":"message_delta","delta":{"stop_reason":"tool_use" if calls else "end_turn"},"usage":{"output_tokens":3}})
        if terminal:events.append({"type":"message_stop"})
    else:
        events=[{"type":"response.reasoning_text.delta","delta":"private-marker"},{"type":"response.output_text.delta","delta":text}]
        for i,(name,args) in enumerate(calls):
            events.extend([{"type":"response.output_item.added","output_index":i,"item":{"type":"function_call","call_id":"c%d"%i,"name":name,"arguments":""}},
                {"type":"response.function_call_arguments.delta","output_index":i,"delta":json.dumps(args)},
                {"type":"response.function_call_arguments.done","output_index":i,"arguments":json.dumps(args)}])
        if terminal:events.append({"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":7,"output_tokens":3}}})
    lines=[b"data: "+json.dumps(event).encode()+b"\n\n" for event in events]
    if protocol=="chat_completions" and terminal:lines.append(b"data: [DONE]\n\n")
    # HttpTransport yields lines, not whole SSE event packets.
    return [line for packet in lines for line in packet.splitlines(keepends=True)]

class StreamingTransport(Transport):
    def stream(self,request,*,timeout_s):
        self.requests.append(request)
        return StreamResponse(200,{},iter(self.replies.pop(0)))

@pytest.mark.parametrize("protocol",PROTOCOLS)
def test_streaming_full_batch_and_public_only_callbacks(tmp_path,monkeypatch,protocol):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    effects=(("read_file",{"path":"one.txt"}),("read_file",{"path":"two.txt"}))
    transport=StreamingTransport([stream_reply(protocol,calls=effects),stream_reply(protocol,text="streamed reply")]);events=[]
    session=make_session(tmp_path,protocol,transport,streaming=True,on_presentation=lambda kind,value:events.append((kind,value)))
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="stream-batch")
        result=session.execute_loop()
        assert result.outcome.value=="RESPONSE_ENDED" and result.public_text=="streamed reply"
        assert len(session.broker.adapters["read_file"].invocations)==2 and len(transport.requests)==2
        assert "private-marker" not in str(events)
        assert all(kind in ("text","status") for kind,value in events)
    finally:session.close()

@pytest.mark.parametrize("protocol",PROTOCOLS)
def test_missing_stream_terminal_cannot_execute_partial_calls(tmp_path,monkeypatch,protocol):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    transport=StreamingTransport([stream_reply(protocol,calls=(("read_file",{"path":"one.txt"}),),terminal=False)])
    session=make_session(tmp_path,protocol,transport,streaming=True)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="partial")
        result=session.execute_loop()
        assert result.outcome.value=="STOPPED_FOR_SAFETY"
        assert not session.broker.adapters["read_file"].invocations and result.core_decision is None
        assert session.execute_loop().outcome.value=="STOPPED_FOR_SAFETY"
        assert len(transport.requests)==1
    finally:session.close()


def test_mixed_control_batch_is_rejected_before_first_effect(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.providers import ProviderFailure
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    transport=Transport([reply("chat_completions",calls=(("read_file",{"path":"one.txt"}),("request_input",{"question":"where?"})))])
    session=make_session(tmp_path,"chat_completions",transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="mixed-control")
        with pytest.raises(ProviderFailure,match="EXCLUSIVE"):session.execute_loop()
        assert not session.broker.adapters["read_file"].invocations
    finally:session.close()


def test_pause_then_resume_uses_durable_remaining_batch_without_refetch(tmp_path,monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    transport=Transport([reply("chat_completions",calls=(("read_file",{"path":"one.txt"}),("read_file",{"path":"two.txt"}))),reply("chat_completions",text="resumed")])
    session=make_session(tmp_path,"chat_completions",transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="pause-batch")
        adapter=session.broker.adapters["read_file"];invoke=adapter.invoke
        def invoked(call):
            result=invoke(call)
            if len(adapter.invocations)==1:session.inbox_service.submit(request_id="pause",kind="control",content="pause",payload={"verb":"pause"})
            return result
        adapter.invoke=invoked
        first=session.execute_loop()
        assert first.termination_reason=="USER_PAUSE" and len(transport.requests)==1 and len(adapter.invocations)==1
        session.inbox_service.submit(request_id="resume",kind="control",content="resume",payload={"verb":"resume"})
        result=session.execute_loop()
        assert result.public_text=="resumed"
        assert len(transport.requests)==2 and len(adapter.invocations)==2
        assert session.core.budget_view()["occupied"]["requests"]==2
    finally:session.close()


def test_steer_at_action_boundary_reaches_next_actual_request(tmp_path,monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    transport=Transport([reply("chat_completions",calls=(("read_file",{"path":"one.txt"}),("read_file",{"path":"two.txt"}))),reply("chat_completions",text="seen")])
    session=make_session(tmp_path,"chat_completions",transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="steer-batch")
        adapter=session.broker.adapters["read_file"];invoke=adapter.invoke
        def invoked(call):
            result=invoke(call)
            if len(adapter.invocations)==1:session.inbox_service.submit(request_id="steer",kind="steer",content="additional-context-marker")
            return result
        adapter.invoke=invoked
        session.execute_loop()
        assert len(transport.requests)==2 and len(adapter.invocations)==2
        assert b"additional-context-marker" in transport.requests[-1].body
        assert session._epoch==1
    finally:session.close()


def test_formal_question_answer_resumes_same_turn_control_without_extra_ask_request(tmp_path,monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    transport=Transport([reply("chat_completions",text="",calls=(("request_input",{"question":"which file?"}),)),reply("chat_completions",text="answer noted")])
    session=make_session(tmp_path,"chat_completions",transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="question-answer")
        session.execute_loop();question_id=session.last_run_snapshot.question_id
        session.inbox_service.submit(request_id="answer",kind="answer",content="one.txt",payload={"question_id":question_id})
        result=session.execute_loop()
        assert result.public_text=="answer noted" and len(transport.requests)==2
        body=json.loads(transport.requests[-1].body)
        assert any(m.get("role")=="tool" and m.get("content")=="one.txt" for m in body["messages"])
        assert session.core.budget_view()["occupied"]["tool_calls"]==0
    finally:session.close()


@pytest.mark.parametrize("restart",[False,True])
def test_core_ask_decision_same_cached_action_resume_without_second_model_charge(tmp_path,monkeypatch,restart):
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    transport=Transport([reply("chat_completions",calls=(("read_file",{"path":"one.txt"}),)),reply("chat_completions",text="approved result")])
    session=make_session(tmp_path,"chat_completions",transport)
    # Recreate the real peer with a profile that PROMPTS for reads, so Core records a real ASK.
    # A missing profile is not "ask": Core substitutes an allow-read/write default (zr_abi_v05
    # PeerV05.__init__), which is why the old `permission_profile=None` premise was stale.
    session.close()
    ws=session.workspace
    ask_profile=tmp_path/"ask-profile.json"
    ask_profile.write_text(json.dumps({"policy_version":"v2","rules":[{"capabilities":["read"],"authorization":"prompt"}]}),encoding="utf-8")
    spec=ProviderSpec(provider_id="native-v2",model="offline",base_url="https://example.invalid/v1",api_key_env="UNUSED",rate_limit=RateLimitProfile(max_retries=0))
    model=NativeModelAdapter(spec,transport=transport,credential_resolver=lambda _spec:"")
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=session.meta_root,run_home=session.run_home,native_host_config=tmp_path/"host.json",
        tool_call_bounds=bounds(),model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=8192,wall_seconds=30),model=model,permission_profile=ask_profile,use_workspace_catalogue=True)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="approval-batch")
        first=session.execute_loop()
        assert first.outcome.value=="ASKED_HUMAN" and "APPROVAL_REQUIRED" in first.termination_reason
        assert len(transport.requests)==1 and not session.broker.adapters["read_file"].invocations
        records=session.core.list_approvals();ticket=records[0]
        assert ticket.actual_args=={"path":"one.txt"} and ticket.status=="PENDING"
        if restart:
            session.close()
            model=NativeModelAdapter(spec,transport=transport,credential_resolver=lambda _:"")
            session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=session.meta_root,run_home=session.run_home,native_host_config=tmp_path/"host.json",
                tool_call_bounds=bounds(),model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=8192,wall_seconds=30),model=model,permission_profile=ask_profile,use_workspace_catalogue=True)
            session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="approval-batch")
            assert session.last_run_snapshot.outcome=="ASKED_HUMAN"
            waiting=session.execute_loop()
            assert waiting.outcome.value=="ASKED_HUMAN" and len(transport.requests)==1
            assert session.core.list_approvals()[0].request_id==ticket.request_id
        session.core.host_decide_approval(ticket.request_id,decision="allow")
        result=session.execute_loop()
        assert result.public_text=="approved result"
        assert len(transport.requests)==2 and len(session.broker.adapters["read_file"].invocations)==1
        assert session.core.budget_view()["occupied"]["requests"]==2
    finally:session.close()


def test_hundred_large_wire_history_groups_cannot_escape_input_budget(tmp_path):
    from types import SimpleNamespace
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.model_turns import ModelAction,ModelTurnResult,ModelUsage,TurnTermination,arguments_digest
    from zonghe_runtime.runtime.workspace_tool_family import workspace_registry
    from zonghe_runtime.runtime.tool_catalog import build_catalog
    registry,_=workspace_registry(tmp_path)
    transport=Transport([reply("chat_completions",text="bounded response")])
    model=NativeModelAdapter(ProviderSpec(provider_id="bounded",model="offline",base_url="https://example.invalid/v1",api_key_env="UNUSED",rate_limit=RateLimitProfile(max_retries=0)),
        transport=transport,credential_resolver=lambda _spec:"",max_input_bytes=32768)
    model.bind_tools(lambda:registry,build_catalog)
    manifest,bindings,categories=model._view()
    history=[]
    for i in range(120):
        args={"path":"notes.txt"};action=ModelAction("c%d"%i,"read_file",args,arguments_digest(args),bindings["read_file"])
        result=ModelTurnResult("h%d"%i,"chat_completions",TurnTermination.ACTIONS,"historical",(action,),ModelUsage())
        history.extend([("assistant",result),("tool",(action.call_id,"UNKNOWN raw output "+"x"*200000,"artifact:call-%d"%i))])
    model.restore_history(history)
    context="CORE_AUTHORITY_PROTECTED | UNKNOWN | artifact:preserve"
    result=model.next_turn(SimpleNamespace(context=SimpleNamespace(text=context)))
    request=transport.requests[0];body=json.loads(request.body)
    assert len(request.body)<=32768
    assert context in body["messages"][-1]["content"]
    assert "artifact:call-119" in str(body) and "UNKNOWN" in str(body)
    calls={c["id"] for m in body["messages"] for c in m.get("tool_calls",[])}
    results={m["tool_call_id"] for m in body["messages"] if m.get("role")=="tool"}
    assert calls==results=={"c119"}
    assert len(model._history)<=3
    assert result.omissions[0]["count"]==119


def test_input_limit_does_not_truncate_protected_frame_or_send_http(tmp_path):
    from types import SimpleNamespace
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    from zonghe_runtime.runtime.workspace_tool_family import workspace_registry
    from zonghe_runtime.runtime.tool_catalog import build_catalog
    from zonghe_runtime.runtime.providers import ProviderFailure
    registry,_=workspace_registry(tmp_path);transport=Transport([])
    model=NativeModelAdapter(ProviderSpec(provider_id="bounded",model="offline",base_url="https://example.invalid/v1",api_key_env="UNUSED"),transport=transport,
        credential_resolver=lambda _spec:"",max_input_bytes=2048)
    model.bind_tools(lambda:registry,build_catalog)
    with pytest.raises(ProviderFailure,match="INPUT_LIMIT"):
        model.next_turn(SimpleNamespace(context=SimpleNamespace(text="CORE_PROTECTED"*1000)))
    assert not transport.requests


def test_new_session_restores_remaining_batch_without_replaying_settled_action(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    transport=Transport([reply("chat_completions",calls=(("read_file",{"path":"one.txt"}),("read_file",{"path":"two.txt"})))])
    first=make_session(tmp_path,"chat_completions",transport)
    first.open(spec_ref="T-NATIVE-SESSION",idempotency_key="restart-batch")
    adapter=first.broker.adapters["read_file"];invoke=adapter.invoke
    def invoked(call):
        result=invoke(call)
        if len(adapter.invocations)==1:first.inbox_service.submit(request_id="pause",kind="control",content="pause",payload={"verb":"pause"})
        return result
    adapter.invoke=invoked
    assert first.execute_loop().termination_reason=="USER_PAUSE"
    first.close()
    followup=Transport([reply("chat_completions",text="after restart")])
    model=NativeModelAdapter(ProviderSpec(provider_id="native-v2",model="offline",base_url="https://example.invalid/v1",api_key_env="UNUSED",rate_limit=RateLimitProfile(max_retries=0)),transport=followup,credential_resolver=lambda _spec:"")
    second=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=first.workspace,meta_root=first.meta_root,run_home=first.run_home,native_host_config=tmp_path/"host.json",
        tool_call_bounds=bounds(),model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=8192,wall_seconds=30),model=model,permission_profile=tmp_path/"profile.json",use_workspace_catalogue=True)
    try:
        second.open(spec_ref="T-NATIVE-SESSION",idempotency_key="restart-batch")
        second.inbox_service.submit(request_id="resume",kind="control",content="resume",payload={"verb":"resume"})
        result=second.execute_loop()
        assert result.public_text=="after restart"
        assert len(followup.requests)==1
        calls=second.broker.adapters["read_file"].invocations
        assert len(calls)==1 and calls[0].args["path"]=="two.txt"
        occupied=second.core.budget_view()["occupied"]
        assert occupied["requests"]==2 and occupied["tool_calls"]==2
    finally:second.close()


def test_unknown_action_is_not_automatically_replayed_from_cursor(tmp_path,monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    transport=Transport([reply("chat_completions",calls=(("read_file",{"path":"one.txt"}),("read_file",{"path":"two.txt"})))])
    session=make_session(tmp_path,"chat_completions",transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="unknown-batch")
        adapter=session.broker.adapters["read_file"];calls=[]
        def lost(call):calls.append(call);raise RuntimeError("simulated lost observation after dispatch")
        adapter.invoke=lost
        first=session.execute_loop()
        assert first.termination_reason=="UNKNOWN_ACTION_REQUIRES_REVIEW"
        second=session.execute_loop()
        assert second.termination_reason=="UNKNOWN_PENDING_ACTION_REQUIRES_REVIEW"
        assert len(calls)==1 and len(transport.requests)==1
    finally:session.close()


def test_descriptor_version_change_blocks_cached_second_action(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.providers import ProviderFailure
    from zonghe_runtime.runtime.tools import ToolRegistry,ToolRegistration
    from zonghe_runtime.runtime.effect_class import EffectClass,PermissionClass
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    transport=Transport([reply("chat_completions",calls=(("read_file",{"path":"one.txt"}),("read_file",{"path":"two.txt"})))])
    session=make_session(tmp_path,"chat_completions",transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="schema-change")
        adapter=session.broker.adapters["read_file"];invoke=adapter.invoke
        def invoked(call):
            result=invoke(call)
            if len(adapter.invocations)==1:
                session.registry=ToolRegistry([ToolRegistration(tool_id="read_file",effect_class=EffectClass.RECONCILABLE_WRITE,permission_class=PermissionClass.WRITE)])
            return result
        adapter.invoke=invoked
        with pytest.raises(ProviderFailure,match="MISMATCH|CHANGED"):session.execute_loop()
        assert len(adapter.invocations)==1 and len(transport.requests)==1
    finally:session.close()


def test_complete_output_limit_and_malformed_arguments_never_dispatch(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.providers import ProviderFailure
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    document=reply("chat_completions",calls=(("read_file",{"path":"one.txt"}),))
    document["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]='{"path":"one.txt","path":"two.txt"}'
    session=make_session(tmp_path,"chat_completions",Transport([document]))
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="malformed")
        with pytest.raises(ProviderFailure,match="MALFORMED"):session.execute_loop()
        assert session.execute_loop().termination_reason=="MODEL_BUDGET_UNKNOWN_REQUIRES_REVIEW"
        assert not session.broker.adapters["read_file"].invocations
    finally:session.close()
    # Independent trusted finite output bound; no complete response artifact may be published.
    directory=tmp_path/"limit";directory.mkdir()
    session=make_session(directory,"chat_completions",Transport([reply("chat_completions",text="z"*5000)]))
    session.model.max_output_bytes=512
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="output-limit")
        with pytest.raises(ProviderFailure,match="OUTPUT_LIMIT"):session.execute_loop()
        assert not session.broker.adapters["read_file"].invocations
        assert not session.artifacts.get("fake-response")
    finally:session.close()


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_v2_cancel_interrupts_inflight_request_without_core_pass(tmp_path,monkeypatch,protocol):
    from threading import Event,Thread
    from zonghe_runtime.runtime.providers import ProviderFailure,ProviderFailureKind
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    class Blocking:
        def __init__(self):self.started=Event();self.cancelled=Event();self.requests=[]
        def cancel(self):self.cancelled.set()
        def send(self,request,*,timeout_s):
            self.requests.append(request)
            self.started.set();assert self.cancelled.wait(5)
            raise ProviderFailure("REQUEST_CANCELLED",kind=ProviderFailureKind.STREAM_INTERRUPTED,provider_id="native-v2")
    transport=Blocking();session=make_session(tmp_path,protocol,transport)
    occupied={}
    original_close=session.close
    def capture_close():
        if not session.closed:
            occupied.update(session.core.budget_view()["occupied"])
        return original_close()
    session.close=capture_close
    errors=[]
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="v2-cancel")
        def cancel():
            try:
                assert transport.started.wait(5)
                session.inbox_service.submit(request_id="cancel",kind="control",content="cancel",payload={"verb":"cancel"})
            except BaseException as exc:errors.append(exc)
        sender=Thread(target=cancel);sender.start()
        try:result=session.execute_loop()
        finally:sender.join(7)
        assert not errors and result.termination_reason=="USER_CANCEL"
        assert result.core_decision is None and session.last_run_snapshot.core_verdict is None
        assert any("USER_CANCEL" in e.entry.detail for e in session.log.entries)
        if not session.closed:
            occupied.update(session.core.budget_view()["occupied"])
        assert occupied["requests"] == 1 and occupied["tokens"] == 50 and occupied["output_bytes"] == 8192
        assert len(transport.requests) == 1 and transport.cancelled.is_set()
    finally:session.close()


def test_propose_finish_control_is_only_a_core_proposal(tmp_path,monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    transport=Transport([reply("chat_completions",calls=(("propose_finish",{"rationale":"model claims done"}),))])
    session=make_session(tmp_path,"chat_completions",transport,admitted=True)
    try:
        session.open(spec_ref=session.core.task_id,idempotency_key="finish-proposal")
        result=session.execute_loop()
        assert result.outcome.value=="CORE_DECIDED" and not result.core_accepted
        assert session.core.budget_view()["occupied"]["tool_calls"]==0
    finally:session.close()

def test_old_raw_spec_cannot_enter_new_native_acceptance(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.real_core_client_v05 import CoreV05Refused
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    transport=Transport([reply("chat_completions",calls=(("propose_finish",{"rationale":"cannot weaken old admission"}),))])
    session=make_session(tmp_path,"chat_completions",transport,raw_spec=True)
    try:
        # The refusal moved earlier: a raw pre-admission spec is refused at open_run,
        # not only when a finish proposal reaches acceptance. Either way the old route
        # can never enter the new acceptance path.
        with pytest.raises(CoreV05Refused,match="READMIT_REQUIRED"):
            session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="old-finish-refused")
            session.execute_loop()
        # The run never opened, so there is no Core budget row to read back. The
        # observable no-effect fact is that no model request was ever made.
        assert transport.requests == []
    finally:session.close()

def test_response_terminal_checkpoint_resume_is_read_only(tmp_path,monkeypatch):
    monkeypatch.delenv('ZONGHE_RUN_HOME',raising=False)
    transport=Transport([reply('chat_completions',text='durable answer')])
    session=make_session(tmp_path,'chat_completions',transport)
    try:
        session.open(spec_ref='T-NATIVE-SESSION',idempotency_key='terminal')
        first=session.execute_loop()
        second=session.execute_loop()
        assert second.outcome.value=='RESPONSE_ENDED'
        assert second.public_text=='durable answer'
        assert second.response_artifact_id==first.response_artifact_id
        assert len(transport.requests)==1
    finally:session.close()


@pytest.mark.parametrize("question",[False,True])
def test_reopened_native_session_projects_reply_or_original_question_without_http(tmp_path,monkeypatch,question):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    response=reply("chat_completions",text="durable answer",calls=(("request_input",{"question":"original question"}),) if question else ())
    first=make_session(tmp_path,"chat_completions",Transport([response]))
    first.open(spec_ref="T-NATIVE-SESSION",idempotency_key="presentation")
    first.execute_loop();old=first.last_run_snapshot;first.close()
    transport=Transport([])
    from zonghe_runtime.runtime.native_model import NativeModelAdapter
    model=NativeModelAdapter(first.model.spec,transport=transport,credential_resolver=lambda _:"")
    second=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=first.workspace,meta_root=first.meta_root,run_home=first.run_home,native_host_config=tmp_path/"host.json",
        tool_call_bounds=bounds(),model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=8192,wall_seconds=30),model=model,permission_profile=tmp_path/"profile.json",use_workspace_catalogue=True)
    try:
        second.open(spec_ref="T-NATIVE-SESSION",idempotency_key="presentation")
        restored=second.last_run_snapshot
        assert restored.outcome==old.outcome
        assert restored.public_text==old.public_text
        assert restored.question_id==old.question_id
        result=second.execute_loop()
        assert result.outcome.value==old.outcome
        assert second.last_run_snapshot.question_id==old.question_id
        assert not transport.requests
        if not question:
            assert second.artifacts.read(artifact_id=old.response_artifact_id,offset=0,limit=100)[0].content=="durable answer"
    finally:second.close()


def test_persisted_complete_reply_source_with_unfinished_cursor_does_not_recharge_model(tmp_path,monkeypatch):
    from zonghe_runtime.runtime.log import Actor,RuntimeEventKind
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    transport=Transport([reply("chat_completions",text="captured terminal")])
    session=make_session(tmp_path,"chat_completions",transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="terminal-gap")
        session.execute_loop()
        cursor=next(json.loads(e.entry.detail)["state"] for e in reversed(session._log.entries) if '"event": "MODEL_V2_CURSOR"' in e.entry.detail)
        cursor["status"]="pending"
        session._log.append(actor=Actor.RUNTIME,kind=RuntimeEventKind.MODEL_TURN,authority_epoch=session._epoch,wall_time=1,
            detail=json.dumps(dict(event="MODEL_V2_CURSOR",version=2,state=cursor)))
        assert session.execute_loop().public_text=="captured terminal"
        assert len(transport.requests)==1
    finally:session.close()


@pytest.mark.parametrize("unknown",["model","effect"])
def test_unknown_core_budget_or_effect_blocks_remaining_batch_and_never_replays(tmp_path,monkeypatch,unknown):
    from dataclasses import replace
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    response=reply("chat_completions",calls=(("read_file",{"path":"one.txt"}),("read_file",{"path":"two.txt"})))
    if unknown=="model":response.pop("usage")
    transport=Transport([response])
    session=make_session(tmp_path,"chat_completions",transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="unknown-"+unknown)
        adapter=session.broker.adapters["read_file"];invoke=adapter.invoke
        if unknown=="effect":
            adapter.invoke=lambda call:replace(invoke(call),capture_complete=None,output_bytes=None,output_digest=None)
        first=session.execute_loop()
        assert first.outcome.value=="STOPPED_FOR_SAFETY"
        assert first.termination_reason in ("MODEL_BUDGET_UNKNOWN_REQUIRES_REVIEW","CORE_SETTLEMENT_UNKNOWN_REQUIRES_REVIEW")
        count=len(adapter.invocations)
        assert count==(0 if unknown=="model" else 1)
        session.execute_loop()
        assert len(adapter.invocations)==count and len(transport.requests)==1
    finally:session.close()


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_missing_usage_plain_reply_is_display_only_without_pass_refund_or_next_request(tmp_path,monkeypatch,protocol):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    response=reply(protocol,text="visible unknown usage");response.pop("usage")
    transport=Transport([response]);session=make_session(tmp_path,protocol,transport)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="unknown-reply")
        result=session.execute_loop()
        assert result.outcome.value=="RESPONSE_ENDED" and result.core_decision is None
        assert result.public_text=="visible unknown usage"
        assert session.core.budget_view()["occupied"]["tokens"]==50
        assert session.last_run_snapshot.usage_complete is False
        session.execute_loop()
        assert len(transport.requests)==1
    finally:session.close()

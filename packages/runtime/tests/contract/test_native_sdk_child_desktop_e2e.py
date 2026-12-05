from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
from pathlib import Path
import sqlite3
import threading
import time
from unittest.mock import patch

from test_upg6_native_config import config_value,save_config,CORE,RUNTIME
from test_upg6_native_backend import wait_snapshot
from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService


def _native_capabilities():
    return {
        "sdk": {
            "enabled":True,
            "bounds":{"requests":0,"tool_calls":1,"tokens":0,"output_bytes":8192,"wall_seconds":10},
            "allowed_tool_ids":["read_file"],"max_callbacks":2,"max_argument_bytes":2048,"max_output_bytes":4096,
        },
        "child": {
            "enabled":True,"provider_id":"synthetic-local","depth":1,
            "aggregate_bounds":{"requests":2,"tool_calls":2,"tokens":100,"output_bytes":200000,"wall_seconds":60},
            "model_request_bounds":{"requests":1,"tool_calls":0,"tokens":50,"output_bytes":8192,"wall_seconds":30},
            "tool_call_bounds":{"requests":0,"tool_calls":1,"tokens":0,"output_bytes":4096,"wall_seconds":10},
            "max_model_requests":2,"max_actions":2,"context_chars":4096,
            "allowed_tools":["read_file"],"allowed_paths":["notes.txt"],
        },
    }


class _ScriptedServer:
    def __init__(self,mode):
        self.mode=mode;self.requests=[];self.parent_requests=0;self.child_requests=0;self.lock=threading.Lock()
        owner=self
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                headers={key.lower():value for key,value in self.headers.items()}
                with owner.lock:
                    owner.requests.append(dict(path=self.path,headers=headers,body=body))
                    functions=[item.get("function",{}).get("name") for item in body.get("tools",[])]
                    if owner.mode=="child":
                        if "delegate_subagent" in functions:
                            owner.parent_requests+=1
                            if owner.parent_requests==1:
                                message=owner._tool("delegate_subagent",{"brief":{"objective":"inspect notes.txt"}},"p-child")
                            else:
                                message={"role":"assistant","content":"I reviewed the child observation"}
                        else:
                            owner.child_requests+=1
                            if owner.child_requests==1:
                                message=owner._tool("read_file",{"path":"notes.txt"},"c-read")
                            else:
                                message={"role":"assistant","content":"DONE is only the child's claim"}
                    elif owner.mode=="sdk":
                        if "run_code" in functions:
                            owner.parent_requests+=1
                            message=owner._tool("run_code",{"code":"print(sdk.call('read_file', {'path':'notes.txt'})['material'])"},"p-sdk")
                        else:
                            owner.parent_requests+=1
                            message={"role":"assistant","content":"must not be reached"}
                    elif owner.mode=="disabled":
                        owner.parent_requests+=1
                        message=owner._tool("delegate_subagent",{"brief":{"objective":"inspect notes.txt"}},"p-disabled")
                    else:raise AssertionError(owner.mode)
                response={"choices":[{"message":message,"finish_reason":"tool_calls" if "tool_calls" in message else "stop"}],
                    "usage":{"prompt_tokens":7,"completion_tokens":3,"total_tokens":10}}
                raw=json.dumps(response).encode()
                self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
            def log_message(self,*_):pass
        self.server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.endpoint=f"http://127.0.0.1:{self.server.server_port}/v1"
    @staticmethod
    def _tool(name,args,call_id):
        return {"role":"assistant","content":"","tool_calls":[{"id":call_id,"type":"function","function":{"name":name,"arguments":json.dumps(args)}}]}
    def close(self):
        self.server.shutdown();self.server.server_close();self.thread.join(3)


def _backend_config(tmp_path,server,mode):
    workspace=tmp_path/"workspace";workspace.mkdir();(workspace/"notes.txt").write_text("native desktop note",encoding="utf-8")
    value=config_value(workspace,server.endpoint)
    value["provider"]["max_output_tokens"]=32
    value["task_budget"]={"requests":20,"tool_calls":20,"tokens":2000,"output_bytes":1000000,"wall_seconds":600}
    value["model_request_bounds"]={"requests":1,"tool_calls":0,"tokens":50,"output_bytes":65536,"wall_seconds":30}
    value["tool_call_bounds"]={"requests":0,"tool_calls":1,"tokens":0,"output_bytes":65536,"wall_seconds":30}
    value["task_max_turns"]=5
    value["capabilities"]=["read"]
    value["tool_effects"]={"read_file":"PURE_READ"}
    value["native_capabilities"]={"sdk":{"enabled":False},"child":{"enabled":False}}
    if mode=="child":
        value["native_capabilities"]={"sdk":{"enabled":False},"child":_native_capabilities()["child"]}
        value["tool_effects"]["delegate_subagent"]="PURE_READ"
    elif mode=="sdk":
        value["native_capabilities"]=_native_capabilities()
        value["tool_effects"]["delegate_subagent"]="PURE_READ"
        value["capabilities"].append("command")
        value["tool_effects"]["run_code"]="NON_IDEMPOTENT_COMMAND"
    profile=tmp_path/"permission-profile.json"
    rules=[{"capabilities":["read"],"authorization":"allow"}]
    if mode=="sdk":rules.append({"capabilities":["command"],"authorization":"allow"})
    profile.write_text(json.dumps({"policy_version":"v2","rules":rules}),encoding="utf-8")
    value["permission_profile"]=str(profile)
    return workspace,value


def _run_desktop(tmp_path,mode):
    server=_ScriptedServer(mode);workspace,value=_backend_config(tmp_path,server,mode)
    backend=load_native_backend(save_config(tmp_path,value),tmp_path/"native-state")
    return server,workspace,backend


def test_native_desktop_loaded_config_runs_parent_child_core_chain_and_preserves_claim_boundary(tmp_path,monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    server,workspace,backend=_run_desktop(tmp_path,"child")
    try:
        with patch("zonghe_runtime.desktop.native_config.WindowsCredentialStore",side_effect=AssertionError("no real credential reads")):
            with DesktopService(state_root=tmp_path/"service",backend=backend) as service:
                ack=service.handle(dict(requestId="child-start",method="workbench.start",payload=dict(workspacePath=str(workspace),prompt="Read notes.txt")))
                assert ack["ok"] and ack["result"]["state"]=="QUEUED"
                snapshot=wait_snapshot(service,lambda s:s["header"].get("execution")=="FINISHED")
                assert snapshot["header"]["verdict"]=="UNKNOWN"
                assert len(server.requests)==4 and server.parent_requests==2 and server.child_requests==2
                parent_followup=server.requests[3]["body"]
                assert "UNTRUSTED_CLAIM" in json.dumps(parent_followup) and "DONE is only the child's claim" in json.dumps(parent_followup)
                child_functions=[x["function"]["name"] for x in server.requests[1]["body"]["tools"]]
                assert set(child_functions)=={"read_file","request_input"}
                assert all(not any(key in item["headers"] for key in ("authorization","x-api-key")) for item in server.requests)
                child=backend._facade._session.broker.adapters["delegate_subagent"]
                budget=backend._facade._session.core.budget_view()["occupied"]
                assert budget["requests"]==4 and budget["tool_calls"]==2 and budget["tokens"]==40
                assert child.last_parent_settlement.actual.requests==2 and child.last_parent_settlement.actual.tokens==20
                assert child.last_child_session_id==child.last_child_log.run_id!=backend._facade._session.run_id
    finally:server.close()


def test_native_desktop_sdk_callback_is_known_but_outer_code_stays_unknown(tmp_path,monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    server,workspace,backend=_run_desktop(tmp_path,"sdk")
    try:
        with patch("zonghe_runtime.desktop.native_config.WindowsCredentialStore",side_effect=AssertionError("no real credential reads")):
            with DesktopService(state_root=tmp_path/"service",backend=backend) as service:
                ack=service.handle(dict(requestId="sdk-start",method="workbench.start",payload=dict(workspacePath=str(workspace),prompt="Read notes.txt with the SDK")))
                assert ack["ok"] and ack["result"]["state"]=="QUEUED"
                waiting = wait_snapshot(service, lambda s: s["header"]["execution"] == "WAITING_FOR_APPROVAL")
                assert len(waiting["pendingApprovals"]) == 1
                ticket = waiting["pendingApprovals"][0]
                assert ticket["toolId"] == "run_code"
                assert ticket["argsDigest"] and ticket["invocationId"]
                assert len(server.requests) == 1
                approval = service.handle(dict(
                    requestId="approve-sdk-fixture", method="workbench.approve",
                    payload=dict(requestId=ticket["requestId"], decision="allow"),
                ))
                assert approval["ok"], approval
                snapshot=wait_snapshot(service,lambda s:s["header"].get("execution")=="BLOCKED")
                assert len(server.requests)==1 and server.parent_requests==1
                session=backend._facade._session
                code=session.broker.adapters["run_code"]
                assert code.last_exit_code==0 and not code.last_guest_stderr
                assert code.last_guest_stdout.strip()=="native desktop note"
                callback_events=[json.loads(entry.entry.detail) for entry in session.log.entries if "SDK_CALLBACK" in entry.entry.detail]
                assert len(callback_events)==1 and callback_events[0]["status"]=="RETURNED"
                assert any("UNKNOWN_ACTION_REQUIRES_REVIEW" in entry.entry.detail for entry in session.log.entries)
                callback=session.broker.adapters["read_file"].invocations[0]
                callback_id=callback.attempt_id.removesuffix(":attempt")
                assert session.core._tool_budgets[callback_id].action_class=="sdk_callback"
                budget=session.core.budget_view()["occupied"]
                assert budget["requests"]==1 and budget["tool_calls"]==2 and budget["tokens"]==10
                assert all(not any(key in item["headers"] for key in ("authorization","x-api-key")) for item in server.requests)
                assert snapshot["header"]["verdict"]!="PASS"
    finally:server.close()


def test_native_desktop_default_disabled_keeps_sdk_and_child_unreachable(tmp_path,monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    server,workspace,backend=_run_desktop(tmp_path,"disabled")
    try:
        assert backend.config.sdk_config is None and backend.config.native_child_config is None
        with DesktopService(state_root=tmp_path/"service",backend=backend) as service:
            ack=service.handle(dict(requestId="disabled-start",method="workbench.start",payload=dict(workspacePath=str(workspace),prompt="Do not delegate")))
            assert ack["ok"]
            snapshot=wait_snapshot(service,lambda s:len(server.requests)>=1 and
                (s["header"].get("execution") in {"BLOCKED","UNKNOWN"} or s["availability"]["state"]=="unavailable"))
            assert len(server.requests)==1 and server.parent_requests==1
            assert backend._facade._session.broker.adapters.get("delegate_subagent") is None
            offered=[item.get("function",{}).get("name") for item in server.requests[0]["body"].get("tools",[])]
            assert "delegate_subagent" not in offered and "run_code" not in offered
            assert snapshot["header"]["verdict"]!="PASS"
    finally:server.close()

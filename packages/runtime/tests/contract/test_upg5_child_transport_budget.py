import threading
from test_upg1_session_v05_composition import native_files,bounds,CORE,RUNTIME
from zonghe_runtime.runtime.session import RuntimeSession
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
from zonghe_runtime.runtime.budgeted_model import BudgetedTransport,NormalizedModelUsage
from zonghe_runtime.runtime.provider_transport import HttpRequest,HttpResponse

class Transport:
    def send(self,request,*,timeout_s):return HttpResponse(200,{},b"response")

def test_child_model_request_consumes_parent_slice_once(tmp_path,monkeypatch):
    monkeypatch.delenv("ZONGHE_RUN_HOME",raising=False)
    ws,host,profile=native_files(tmp_path)
    session=RuntimeSession(core_root=CORE,runtime_root=RUNTIME,workspace=ws,meta_root=tmp_path/"meta",run_home=tmp_path/"state",native_host_config=host,tool_call_bounds=bounds(),permission_profile=profile)
    try:
        session.open(spec_ref="T-NATIVE-SESSION",idempotency_key="child-model")
        total=ResourceBounds(requests=2,tool_calls=2,tokens=100,output_bytes=8192,wall_seconds=30)
        parent=session.core.reserve_budget(idempotency_key="parent",action_class="subagent",bounds=total)
        session.core.allocate_child_budget(reservation_id=parent.reservation_id,child_session_id="child",bounds=total,capabilities=["read"])
        transport=BudgetedTransport(transport=Transport(),core=session.core,bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=4096,wall_seconds=10),
            parent_reservation_id=parent.reservation_id,child_session_id="child")
        response=transport.send(HttpRequest(url="http://127.0.0.1/fixture",headers={},body=b"request"),timeout_s=1)
        assert transport.completion_binding() is None
        transport.finish_request(response,usage=NormalizedModelUsage(10,"fixture measured"))
        binding=transport.completion_binding()
        assert set(binding)=={"reservation_id","output_bytes","terminal"}
        assert binding["reservation_id"] and binding["output_bytes"]==8 and binding["terminal"]=="known"
        cross_thread=[]
        thread=threading.Thread(target=lambda: _capture_completion_binding_error(transport,cross_thread))
        thread.start();thread.join()
        assert cross_thread==[RuntimeError]
        assert session.core.close_child_budget("child").closed
        actual=session.core.close_parent_budget(parent.reservation_id).actual
        assert actual.requests==1 and actual.tokens==10 and actual.output_bytes==8
        assert session.core.budget_view()["occupied"]["tokens"]==10
    finally:session.close()

def _capture_completion_binding_error(transport,errors):
    try:transport.completion_binding()
    except RuntimeError as exc:errors.append(type(exc))

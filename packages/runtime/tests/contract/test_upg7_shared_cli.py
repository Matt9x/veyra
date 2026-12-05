"""The native CLI must send commands to the running service, not open a loop."""
import json


def test_cli_status_uses_existing_desktop_service(tmp_path, capsys):
    from zonghe_runtime.desktop.local_channel import LocalChannelServer
    from zonghe_runtime.desktop.service import DesktopService
    from zonghe_runtime.runtime.native_cli import main
    with DesktopService(state_root=tmp_path) as service:
        with LocalChannelServer(service):
            assert main(["--state-root", str(tmp_path), "status"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] and result["result"]["sessions"] == []
    assert result["result"]["header"]["verdict"] is None


def test_cli_answer_preserves_question_identity_and_request_id(tmp_path, capsys):
    from zonghe_runtime.desktop.local_channel import LocalChannelServer
    from zonghe_runtime.desktop.service import DesktopService
    from zonghe_runtime.runtime.native_cli import main
    seen = []
    class Backend:
        def handle(self, req):
            seen.append(req)
            return {"accepted": True}
        def close(self):
            pass
    with DesktopService(state_root=tmp_path, backend=Backend()) as service:
        with LocalChannelServer(service):
            assert main(["--state-root", str(tmp_path), "--request-id", "answer-1", "answer", "q-2", "keep the original scope"]) == 0
    assert seen[0].request_id == "answer-1"
    assert seen[0].method == "workbench.submitAnswer"
    assert seen[0].payload == {"questionId": "q-2", "answer": "keep the original scope"}
    capsys.readouterr()


def test_cli_with_no_host_refuses_instead_of_creating_an_actor(tmp_path, capsys):
    from zonghe_runtime.runtime.native_cli import main
    assert main(["--state-root", str(tmp_path), "start", "--workspace", str(tmp_path), "inspect"]) == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "HOST_UNAVAILABLE"

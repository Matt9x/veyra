from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading

from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from zonghe_runtime.desktop.local_channel import LocalChannelServer
from zonghe_runtime.runtime.native_cli import main
from test_upg6_native_config import config_value, save_config
from test_upg6_native_backend import wait_snapshot


def test_actual_core_native_cli_and_desktop_api_share_question_answer_and_control(tmp_path, capsys):
    calls = []
    class Fixture(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            calls.append(body)
            function = dict(name="request_input", arguments=json.dumps(dict(question="Which note should I explain?")))
            question_call = dict(id="question-one", type="function", function=function)
            message = dict(content="", tool_calls=[question_call]) if len(calls) == 1 else dict(content="The selected note was explained.")
            response = json.dumps(dict(choices=[dict(message=message, finish_reason="tool_calls" if len(calls) == 1 else "stop")], usage=dict(prompt_tokens=9, completion_tokens=7, total_tokens=16))).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)
        def log_message(self, *_):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    workspace = tmp_path/"workspace"
    workspace.mkdir()
    value = config_value(workspace, f"http://127.0.0.1:{server.server_port}/v1")
    root = tmp_path/"native"
    backend = load_native_backend(save_config(tmp_path, value), root)
    def cli(args):
        status = main(["--state-root", str(root), *args])
        captured = capsys.readouterr()
        return status, json.loads(captured.out)
    try:
        with DesktopService(state_root=root, backend=backend) as service:
            with LocalChannelServer(service):
                status, ack = cli(["--request-id", "cli-start", "start", "--workspace", str(workspace), "Explain a selected note"])
                assert status == 0 and ack["result"]["state"] == "QUEUED"
                waiting = wait_snapshot(service, lambda s:s["header"]["execution"] == "WAITING_FOR_INPUT")
                status, viewed = cli(["status"])
                assert status == 0 and viewed["result"]["header"]["runId"] == waiting["header"]["runId"]
                question = waiting["pendingQuestions"][0]["questionId"]
                _, pause = cli(["pause"])
                assert pause["result"]["accepted"] and not pause["result"]["applied"]
                wait_snapshot(service, lambda s:s["header"]["execution"] == "PAUSED")
                # answer from the CLI resumes the same run, never grants permission.
                _, answer = cli(["answer", question, "the first note"])
                assert answer["result"]["accepted"] and not answer["result"]["applied"]
                _, resume = cli(["resume"])
                assert resume["result"]["accepted"]
                def reply_and_owner_ready(snapshot):
                    # The public reply can be visible before the worker releases the session.
                    with backend._lock:
                        return snapshot["header"]["responseEnded"] and not backend._busy

                final = wait_snapshot(service, reply_and_owner_ready)
                assert final["header"]["runId"] == waiting["header"]["runId"]
                assert final["header"]["verdict"] == "UNKNOWN" and len(calls) == 2
                assert "the first note" in json.dumps(calls[-1])
                selected, selected_reply = cli(["select", final["activeSessionId"]])
                assert selected == 0 and selected_reply["ok"] and len(calls) == 2, selected_reply
                # Completed replies cannot be silently resumed or re-run.
                _, ended = cli(["resume"])
                assert ended["ok"] is False and ended["error"]["code"] == "TASK_ENDED_NEW_ADMISSION_REQUIRED"
    finally:
        server.shutdown()
        server.server_close()

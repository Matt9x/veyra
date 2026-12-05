"""Human confirmation of one Core-observed output is distinct from a mechanical check."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading

import pytest

from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from test_upg6_native_config import config_value, save_config
from test_upg6_native_backend import wait_snapshot


@pytest.mark.parametrize("decision", ["accept", "reject"])
def test_exact_output_review_uses_core_record_without_new_model_request(tmp_path, decision):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    calls = []
    class Fixture(BaseHTTPRequestHandler):
        def do_POST(self):
            calls.append(self.rfile.read(int(self.headers["Content-Length"])))
            data = json.dumps(dict(choices=[dict(message=dict(content="Subjective output version one."), finish_reason="stop")],
                usage=dict(prompt_tokens=10, completion_tokens=8, total_tokens=18))).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        def log_message(self, *_): pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        configuration = save_config(tmp_path, config_value(workspace, f"http://127.0.0.1:{server.server_port}/v1"))
        backend = load_native_backend(configuration, tmp_path / "native")
        with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
            assert service.handle(dict(requestId="start", method="workbench.start", payload=dict(workspacePath=str(workspace), prompt="Explain a subjective result")))["ok"]
            before = wait_snapshot(service, lambda s: s["header"]["responseEnded"])
            assert before["header"]["verdict"] == "UNKNOWN"
            assert before["pendingReviews"], before
            review = before["pendingReviews"][0]
            assert review["method"] == "human_review"
            assert review["artifacts"][0]["verificationSource"] == "HOST_ATTESTED"
            assert review["artifacts"][0]["sha256"]
            assert not before["header"].get("userConfirmed")
            injected = service.handle(dict(requestId="injected", method="workbench.reviewOutput", payload=dict(reviewId=review["reviewId"], decision=decision, verdict="PASS")))
            assert injected["error"]["code"] == "SCHEMA_INVALID"
            command = dict(requestId="human-decision", method="workbench.reviewOutput", payload=dict(reviewId=review["reviewId"], decision=decision))
            ack = service.handle(command)
            assert ack["ok"] and ack["result"]["applied"] is False
            assert service.handle(command) == ack
            after = wait_snapshot(service, lambda s: s["revision"] != before["revision"] and not s["pendingReviews"])
            assert len(calls) == 1
            assert after["header"]["responseEnded"]
            assert after["header"]["userConfirmed"] is (decision == "accept")
            assert after["header"]["verdict"] == ("PASS" if decision == "accept" else "UNKNOWN")
            assert after["header"]["acceptanceKind"] == "USER_CONFIRMED"
            assert after["criteria"][0]["method"] == "human_review"
            assert after["criteria"][0]["state"] == ("USER_CONFIRMED" if decision == "accept" else "PENDING")
            assert all(c["state"] != "MECHANICAL_CHECKED" for c in after["criteria"])
            assert service.handle(dict(requestId="replay", method="workbench.reviewOutput", payload=command["payload"]))["error"]["code"] == "UNKNOWN_REVIEW"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(3)

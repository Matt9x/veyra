"""R120 -- a run-terminated verification demand must surface its Exact approval ticket.

The R118 window (outputs/g01-g22-20261103/r119-promotion-20261122) measured the defect this
window repairs: a formal CLI verify re-issued CHECK-1 after the run had terminated, Core
answered REQUIRE_HUMAN (risky_operation_requires_exact_approval), the demand parked
WAITING_FOR_APPROVAL, and the approval ticket had NO serviceable surface. The verify receipt
returns before the async verification job even parks, and the park-time surface travels only
through the generic publish, which a host close during the in-flight verify silently swallows
(the preserved projection kept execution=FINISHED, pendingApprovals=[] and a parked
verification row whose approval had no recorded identity).

The design red lines are unchanged: surfacing is a READ of Core's own PENDING record; the
decision goes through the existing formal approve path (`workbench.approve` -> Core
`host_decide_approval` -> the parked row's re-entry consumes the ticket exactly once); no
auto-approval, no Core bypass, no run replay.

Shape: real Core, real dispatch/admission machinery, synthetic model endpoint (the contract
suite's standard harness). The model turn is plain text, so the run terminates FINISHED and
the declared check is re-issued by the formal verify afterwards -- exactly the R118 order.
"""
import json
import sqlite3
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from test_upg6_native_backend import wait_snapshot


def _workspace(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "checks.py").write_text(
        "import pathlib, sys\n"
        "p = pathlib.Path('count.txt')\n"
        "p.write_text(str(int(p.read_text()) + 1) if p.exists() else '1')\n"
        "print('declared check ran once')\n"
        "sys.exit(1)\n", encoding="utf-8")
    return workspace


class _Model:
    """One plain-text turn: the run terminates FINISHED with the check unissued."""

    def __init__(self):
        self.calls = []
        self.server = None
        self.worker = None

    def start(self):
        outer = self

        class Fixture(BaseHTTPRequestHandler):
            def do_POST(self):
                outer.calls.append(self.rfile.read(int(self.headers["Content-Length"])))
                raw = json.dumps(dict(choices=[dict(message=dict(
                    role="assistant", content="Repair recorded; the declared check settles it."),
                    finish_reason="stop")],
                    usage=dict(prompt_tokens=8, completion_tokens=4, total_tokens=12))).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *_):
                pass
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()
        return self.server.server_port

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join(2)


def _config(tmp_path, workspace, endpoint):
    from test_upg6_native_config import config_value
    value = config_value(workspace, endpoint)
    value["capabilities"] = ["read", "command"]
    value["tool_effects"].update(run_command="NON_IDEMPOTENT_COMMAND", run_tests="NON_IDEMPOTENT_COMMAND")
    value["commands"] = dict(enabled=True, executables=[dict(alias="python", path=sys.executable)], max_timeout_s=30)
    profile = tmp_path / "permission.json"
    profile.write_text(json.dumps(dict(policy_version="v2", rules=[
        dict(capabilities=["read"], authorization="allow"),
        dict(capabilities=["command"], authorization="prompt")])), encoding="utf-8")
    value["permission_profile"] = str(profile)
    return value


def _open_service(tmp_path, value):
    config_path = tmp_path / "runtime-config.json"
    config_path.write_text(json.dumps(value), encoding="utf-8")
    backend = load_native_backend(config_path, tmp_path / "native")
    return DesktopService(state_root=tmp_path / "service", backend=backend)


def test_parked_post_run_demand_surfaces_ticket_across_host_close_and_settles(tmp_path):
    workspace = _workspace(tmp_path)
    model = _Model()
    value = _config(tmp_path, workspace, f"http://127.0.0.1:{model.start()}/v1")
    try:
        prompt = '验收命令：["python","-I","checks.py"]\n预期退出码：1'
        with _open_service(tmp_path, value) as service:
            assert service.handle(dict(requestId="task", method="workbench.start",
                payload=dict(workspacePath=str(workspace), prompt=prompt)))["ok"]
            ended = wait_snapshot(service, lambda s: s["header"].get("responseEnded"))
            assert ended["header"]["execution"] == "FINISHED", ended["header"]
            # The formal verify: the caller gets the queue receipt and (as the CLI does)
            # stops servicing tickets -- the R118 shape. No polling while the job runs.
            receipt = service.handle(dict(requestId="verify-1", method="workbench.verify", payload={}))
            assert receipt["ok"] and receipt["result"]["accepted"] is True
            assert receipt["result"]["applied"] is False
            assert receipt["result"].get("state") is None
        # The host closed while the verification was in flight (the R118 swallow window);
        # the close waits for the job, so the park and its durable record exist on disk.

        # The read-back face: a NEW host on the same state root (recovery/restart) must show
        # the surfaced ticket BEFORE any resume re-drive. Surfacing the parked demand is the
        # park-time fact, not something a lucky publish timing owes the user.
        with _open_service(tmp_path, value) as restored:
            surface = wait_snapshot(restored, lambda s: (s.get("verification") or {}).get("state") == "WAITING_FOR_APPROVAL")
            assert surface["pendingApprovals"], "R118 defect: the parked demand's Exact ticket never surfaced"
            ticket = surface["pendingApprovals"][0]
            # The approver must be told exactly what they are approving.
            assert ticket["toolId"] == "run_tests"
            assert "checks.py" in ticket["summary"]
            assert ticket["status"] == "PENDING"
            assert ticket["invocationId"] == surface["verification"]["checks"][0]["invocation_id"]
            assert ticket["argsDigest"] and ticket["expiresAt"]
            assert ticket["requestId"].startswith("approval-")
            assert surface["header"]["execution"] == "WAITING_FOR_APPROVAL"
            # The parked row now names the ticket it waits on (the R118 row carried no identity).
            row = surface["verification"]["checks"][0]
            assert row.get("approval_request_id") == ticket["requestId"]
            # No auto-decision happened anywhere: Core still holds the ticket PENDING.
            database = next((tmp_path / "native" / "tasks").glob("*/authority-v05.sqlite3"))
            with sqlite3.connect(database) as db:
                assert db.execute("SELECT status FROM exact_approvals").fetchone()[0] == "PENDING"

            # The formal approve path settles the parked demand: Core records the decision,
            # the parked row's re-entry consumes the ticket exactly once, the check runs once.
            decided = restored.handle(dict(requestId="approve-1", method="workbench.approve",
                payload=dict(requestId=ticket["requestId"], decision="allow")))
            assert decided["ok"], decided
            final = wait_snapshot(restored, lambda s: (s.get("verification") or {}).get("state") == "EVIDENCE_RECORDED")
            assert final["verification"]["checks"][0]["invocation_id"] == ticket["invocationId"]
            assert final["verification"]["checks"][0]["exit_code"] == 1
            assert final["header"]["verdict"] == "PASS"
            assert final["header"]["acceptanceKind"] == "MECHANICAL_CHECKED"
            assert (workspace / "count.txt").read_text() == "1"
            assert all(t["requestId"] != ticket["requestId"] for t in final["pendingApprovals"])
            with sqlite3.connect(database) as db:
                assert db.execute("SELECT status FROM exact_approvals").fetchone()[0] == "CONSUMED"
        assert len(model.calls) == 1  # no run replay: the model was never asked again
    finally:
        model.stop()

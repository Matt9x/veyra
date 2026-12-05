"""Behavior checks for the headless desktop boundary; no model calls."""
from io import BytesIO
from pathlib import Path
import json
import pytest


def request(method, payload=None, request_id="r1"):
    return {"requestId": request_id, "method": method, "payload": payload or {}}


def test_unknown_fields_and_authority_injection_rejected():
    from zonghe_runtime.desktop.contracts import validate_request, RequestError
    with pytest.raises(RequestError):
        validate_request(request("workbench.start", {"workspacePath": "C:/tmp", "prompt": "hi", "verdict": "PASS"}))
    with pytest.raises(RequestError):
        validate_request(request("workbench.timeline", {"limit": True}))
    with pytest.raises(RequestError):
        validate_request(request("shell.execute", {"command": "echo nope"}))


def test_blank_start_and_unbounded_artifact_refused():
    from zonghe_runtime.desktop.contracts import validate_request, RequestError
    with pytest.raises(RequestError):
        validate_request(request("workbench.start", {"workspacePath": "C:/tmp", "prompt": " "}))
    with pytest.raises(RequestError):
        validate_request(request("workbench.readArtifact", {"artifactId": "x", "limit": 1048577}))


def test_empty_snapshot_has_no_fabricated_run_or_verdict(tmp_path):
    from zonghe_runtime.desktop.service import DesktopService
    with DesktopService(state_root=tmp_path) as service:
        reply = service.handle(request("workbench.snapshot"))
        assert reply["ok"]
        view = reply["result"]
        assert view["sessions"] == []
        assert view["header"]["verdict"] is None
        assert view["header"]["responseEnded"] is False
        assert view["availability"]["state"] == "unavailable"


def test_unknown_control_is_never_recorded_as_applied(tmp_path):
    from zonghe_runtime.desktop.service import DesktopService
    with DesktopService(state_root=tmp_path) as service:
        reply = service.handle(request("workbench.control", {"verb": "detonate"}))
        assert not reply["ok"]
        assert reply["error"]["code"] == "SCHEMA_INVALID"


def test_server_survives_invalid_utf8_and_bad_json(tmp_path):
    from zonghe_runtime.desktop.api import serve
    from zonghe_runtime.desktop.service import DesktopService
    incoming = BytesIO(b'\xff\n{bad}\n' + json.dumps(request("workbench.snapshot")).encode() + b'\n')
    outgoing = BytesIO()
    with DesktopService(state_root=tmp_path) as service:
        assert serve(incoming, outgoing, service) == 0
    replies = [json.loads(line) for line in outgoing.getvalue().splitlines()]
    assert len(replies) == 3
    assert replies[0]["error"]["code"] == "MALFORMED_FRAME"
    assert replies[1]["error"]["code"] == "MALFORMED_FRAME"
    assert replies[2]["ok"]


def test_two_services_cannot_own_same_state(tmp_path):
    from zonghe_runtime.desktop.service import DesktopService, ServiceError
    with DesktopService(state_root=tmp_path):
        with pytest.raises(ServiceError, match="STATE_IN_USE"):
            DesktopService(state_root=tmp_path)


def test_unavailable_start_is_explicit_and_never_creates_a_fake_task(tmp_path):
    from zonghe_runtime.desktop.service import DesktopService
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    with DesktopService(state_root=tmp_path / "state") as service:
        result = service.handle(request("workbench.start", {"workspacePath": str(workspace), "prompt": "explain"}))
        assert result["error"]["code"] == "PROVIDER_UNAVAILABLE"
        assert service.handle(request("workbench.snapshot", request_id="r2"))["result"]["sessions"] == []


def test_mutation_receipt_survives_restart_and_conflicting_replay_is_refused(tmp_path):
    from zonghe_runtime.desktop.service import DesktopService
    class CountingBackend:
        calls = 0
        def handle(self, req):
            self.calls += 1
            return {"accepted": True, "sequence": self.calls}
        def close(self):
            pass
    backend = CountingBackend()
    command = request("workbench.control", {"verb": "pause"})
    with DesktopService(state_root=tmp_path, backend=backend) as service:
        first = service.handle(command)
        assert service.handle(command) == first
        assert backend.calls == 1
    with DesktopService(state_root=tmp_path, backend=backend) as service:
        assert service.handle(command) == first
        changed = service.handle(request("workbench.control", {"verb": "cancel"}))
        assert changed["error"]["code"] == "REQUEST_CONFLICT"
        assert backend.calls == 1


def test_backend_crash_preserves_unknown_and_does_not_leak_error_text(tmp_path):
    from zonghe_runtime.desktop.service import DesktopService
    class CrashingBackend:
        calls = 0
        def handle(self, req):
            self.calls += 1
            raise RuntimeError("synthetic-secret-must-not-escape")
        def close(self):
            pass
    backend = CrashingBackend()
    command = request("workbench.control", {"verb": "cancel"})
    with DesktopService(state_root=tmp_path, backend=backend) as service:
        reply = service.handle(command)
        assert reply["error"]["code"] == "OUTCOME_UNKNOWN"
        assert "synthetic-secret" not in json.dumps(reply)
    with DesktopService(state_root=tmp_path, backend=backend) as service:
        assert service.handle(command)["error"]["code"] == "OUTCOME_UNKNOWN"
        assert backend.calls == 1


def test_duplicate_json_keys_do_not_override_method(tmp_path):
    from zonghe_runtime.desktop.api import serve
    from zonghe_runtime.desktop.service import DesktopService
    source = BytesIO(b'{"requestId":"x","method":"shell.execute","method":"workbench.snapshot","payload":{}}\n')
    output = BytesIO()
    with DesktopService(state_root=tmp_path) as service:
        serve(source, output, service)
    assert json.loads(output.getvalue())["error"]["code"] == "MALFORMED_FRAME"


def test_acknowledged_command_preserves_original_input_for_recovery(tmp_path):
    import sqlite3
    from zonghe_runtime.desktop.service import DesktopService
    class Queued:
        def handle(self, req):
            return {"accepted": True, "state": "QUEUED"}
        def close(self):
            pass
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    original = request("workbench.start", {"workspacePath": str(workspace), "prompt": "retain this original intent"})
    with DesktopService(state_root=tmp_path / "state", backend=Queued()) as service:
        assert service.handle(original)["ok"]
    with sqlite3.connect(tmp_path / "state" / "desktop.sqlite3") as db:
        row = db.execute("SELECT request_json FROM requests WHERE id='r1'").fetchone()
    assert json.loads(row[0]) == original

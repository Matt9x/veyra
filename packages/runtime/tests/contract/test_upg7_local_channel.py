"""CLI traffic reaches the running desktop service over authenticated local IPC."""
import json
import os
from pathlib import Path
import subprocess
import sys


def test_subprocess_client_uses_the_existing_service_and_durable_request_id(tmp_path):
    from zonghe_runtime.desktop.local_channel import LocalChannelServer
    from zonghe_runtime.desktop.service import DesktopService
    class Backend:
        calls = 0
        def handle(self, req):
            self.calls += 1
            return {"accepted": True, "ownerMarker": "existing-service", "count": self.calls}
        def close(self):
            pass
    backend = Backend()
    command = {"requestId": "shared-1", "method": "workbench.control", "payload": {"verb": "pause"}}
    code = "from pathlib import Path; import json,sys; from zonghe_runtime.desktop.local_channel import local_request; print(json.dumps(local_request(Path(sys.argv[1]),json.loads(sys.argv[2]))))"
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[2] / "src"), PYTHONDONTWRITEBYTECODE="1")
    with DesktopService(state_root=tmp_path, backend=backend) as service:
        with LocalChannelServer(service):
            for _ in range(2):
                completed = subprocess.run([sys.executable, "-B", "-c", code, str(tmp_path), json.dumps(command)], env=env, capture_output=True, timeout=10)
                assert completed.returncode == 0, completed.stderr.decode()
                reply = json.loads(completed.stdout)
                assert reply["result"] == {"accepted": True, "ownerMarker": "existing-service", "count": 1}
            assert backend.calls == 1


def test_closed_host_is_reported_without_spawning_another_loop(tmp_path):
    from zonghe_runtime.desktop.local_channel import LocalChannelServer, local_request
    from zonghe_runtime.desktop.service import DesktopService
    with DesktopService(state_root=tmp_path) as service:
        with LocalChannelServer(service):
            pass
        reply = local_request(tmp_path, {"requestId": "q", "method": "workbench.snapshot", "payload": {}})
        assert reply["error"]["code"] == "HOST_UNAVAILABLE"


def test_local_channel_exposes_only_the_bounded_desktop_api(tmp_path):
    from zonghe_runtime.desktop.local_channel import LocalChannelServer, local_request
    from zonghe_runtime.desktop.service import DesktopService
    with DesktopService(state_root=tmp_path) as service:
        with LocalChannelServer(service):
            reply = local_request(tmp_path, {"requestId": "q", "method": "shell.execute", "payload": {"command": "no"}})
            assert reply["error"]["code"] == "UNKNOWN_METHOD"

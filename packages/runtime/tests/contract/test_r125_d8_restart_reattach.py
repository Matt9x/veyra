"""R125 A9/D8 -- the whole-desktop-service restart re-attach contract.

D8 (ledger `r59_advance.new_owner_decisions`, R110 packet A9) registered a gap:
"the fresh backend never rebuilds `_tasks`, so a task cannot re-attach after a
whole-desktop-service restart". The R125 diagnosis window measured the product
at this exact surface with real process kills and found the registered claim
stale: the durable rebuild exists (`backend.py` init loads the start-queue into
`_starts` and rebuilds `_tasks` from it), and an explicit resume re-attaches
THE SAME Core run (Core `open_run` is idempotency-keyed on the host record).
What the suite never locked is the contract itself -- every restart-shape test
stops at read-only restore (ov02), identity preservation without admission
(upg6 kill) or the parked-approval surface (R120). These tests lock the three
semantics an operator relies on when the service dies:

1. a task killed mid-run re-attaches the SAME run on explicit resume and
   finishes, with the model asked exactly once more (no replay of settled
   turns, no second admission, no duplicate record);
2. a durably-terminal task is never re-mounted: the resume is refused with the
   typed code and nothing is re-driven;
3. the restored service shows every durable task, and the restart itself
   re-drives nothing.

The restart is a REAL process boundary: the first service runs in a subprocess
that is killed hard (no close, no unwinding) once its run is observably
mid-flight -- the same thing a machine restart does to the service process.
The second service is a fresh `load_native_backend` backend on the same state
roots and the same trusted config file, exactly what the launch path builds
after a restart (`desktop/api.py:create_service`). Zero network beyond the
local fixture endpoint; the Core peer is the real in-repo Core.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService

RUNTIME = Path(__file__).resolve().parents[2]
CORE = RUNTIME.parent / "core"

# model_contract_version=2: a plain assistant text turn terminates the run FINISHED
# (the R120 precedent); nothing here reaches a real provider.
FINISH_REPLY = json.dumps(dict(choices=[dict(message=dict(
    role="assistant", content="The workspace answer the resumed run returns."),
    finish_reason="stop")],
    usage=dict(prompt_tokens=8, completion_tokens=4, total_tokens=12))).encode()


class FixtureEndpoint:
    """Local model endpoint. mode=block holds the request so the run stays
    observably RUNNING while the service dies; mode=finish answers at once."""

    def __init__(self, port: int, mode: str, block_s: float = 300.0):
        outer = self
        self.mode = mode
        self.calls: list[bytes] = []

        class Fixture(BaseHTTPRequestHandler):
            def do_POST(self):
                outer.calls.append(self.rfile.read(int(self.headers["Content-Length"])))
                if outer.mode == "block":
                    time.sleep(block_s)
                raw = FINISH_REPLY
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *_):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Fixture)
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()

    @staticmethod
    def free_port() -> int:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            return probe.getsockname()[1]

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join(2)


def trusted_config(root: Path, port: int) -> dict:
    """The launch-path config shape (`desktop/api.py` -> load_native_backend)."""
    return dict(
        schema="zonghe-native-desktop", version=1, model_contract_version=2,
        profile="test", live_enabled=False, core_root=str(CORE), runtime_root=str(RUNTIME),
        workspace_allowlist=[str(root / "workspace")], task_max_turns=3,
        task_budget=dict(requests=10, tool_calls=10, tokens=4096, output_bytes=1000000, wall_seconds=600),
        model_request_bounds=dict(requests=1, tool_calls=0, tokens=512, output_bytes=65536, wall_seconds=60),
        tool_call_bounds=dict(requests=0, tool_calls=1, tokens=0, output_bytes=65536, wall_seconds=300),
        capabilities=["read"], tool_effects={"read_file": "PURE_READ"},
        commands=dict(enabled=False, executables=[], max_output_bytes=65536, max_timeout_s=30),
        provider=dict(provider_id="synthetic-local", name="Local fixture", model="synthetic-v2",
                      protocol="chat_completions", base_url=f"http://127.0.0.1:{port}/v1",
                      credential_mode="none", request_timeout_seconds=5, max_output_tokens=128))


CRASH_CHILD = '''import json, sys, threading, time
import urllib.request
from pathlib import Path
sys.path.insert(0, sys.argv[2])
from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from test_r125_d8_restart_reattach import FixtureEndpoint, trusted_config

root = Path(sys.argv[1]); runtime = Path(sys.argv[2])
port = int(sys.argv[3]); mode = sys.argv[4]; request_ids = sys.argv[5].split(",")
endpoint = FixtureEndpoint(port, mode)
(root / "workspace").mkdir(parents=True, exist_ok=True)
(root / "runtime-config.json").write_text(json.dumps(trusted_config(root, port)), encoding="utf-8")
backend = load_native_backend(root / "runtime-config.json", root / "state")
service = DesktopService(state_root=root / "service", backend=backend)


def record_state(task_id):
    path = root / "state" / "start-queue" / (task_id + ".json")
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8")).get("last_state")


last_task = None
for index, request_id in enumerate(request_ids):
    if last_task is not None:
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline and record_state(last_task) != "FINISHED":
            time.sleep(0.1)
    ack = service.handle(dict(requestId=request_id, method="workbench.start",
                              payload=dict(workspacePath=str(root / "workspace"),
                                           prompt=f"task {index}: state the workspace purpose")))
    assert ack["ok"], ack
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        snapshot = service.handle(dict(requestId="observe", method="workbench.snapshot", payload={}))["result"]
        state = snapshot["header"].get("execution")
        if mode == "block" and state == "RUNNING":
            break
        if mode == "finish" and state in {"FINISHED", "CANCELLED", "FAILED", "BLOCKED"}:
            break
        time.sleep(0.05)
    last_task = snapshot["header"].get("taskId")
print(json.dumps(dict(taskId=snapshot["header"].get("taskId"),
                      runId=snapshot["header"].get("runId"),
                      execution=snapshot["header"].get("execution"))), flush=True)
threading.Event().wait(120)
'''


def _spawn_child(tmp_path: Path, port: int, mode: str, request_ids: str) -> subprocess.Popen:
    """One child process = one whole service instance; killed hard by the caller."""
    env = {k: v for k, v in os.environ.items()
           if k.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP",
                            "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA"}}
    env["PYTHONPATH"] = os.pathsep.join((str(RUNTIME / "src"), str(RUNTIME / "tests" / "contract")))
    script = tmp_path / f"service_{mode}_{request_ids.replace(',', '-')}.py"
    script.write_text(CRASH_CHILD, encoding="utf-8")
    stderr = (tmp_path / f"child-{mode}-{request_ids.replace(',', '-')}.stderr.txt").open("w", encoding="utf-8")
    return subprocess.Popen([sys.executable, str(script), str(tmp_path), str(RUNTIME),
                             str(port), mode, request_ids],
                            stdout=subprocess.PIPE, stderr=stderr, text=True,
                            encoding="utf-8", env=env)


def _read_observation(process: subprocess.Popen, timeout_s: float = 120) -> dict:
    """The child prints one observation line once its service reached the target state."""
    line: list[str] = []

    def reader():
        line.append(process.stdout.readline())

    worker = threading.Thread(target=reader, daemon=True)
    worker.start()
    worker.join(timeout_s)
    if not line or not line[0].strip():
        process.kill()
        process.wait(timeout=15)
        raise AssertionError("service child never reported an observation line (see child stderr capture)")
    return json.loads(line[0])


def _wait(service, predicate, *, timeout_s=60):
    deadline = time.monotonic() + timeout_s
    snapshot = None
    while time.monotonic() < deadline:
        snapshot = service.handle(dict(requestId=f"s{time.monotonic_ns()}",
                                       method="workbench.snapshot", payload={}))["result"]
        if predicate(snapshot):
            return snapshot
        time.sleep(0.05)
    raise AssertionError(f"condition not reached: {json.dumps(snapshot['header'], default=str)[:400]}")


def test_a_service_killed_mid_run_reattaches_the_same_run_on_explicit_resume(tmp_path):
    port = FixtureEndpoint.free_port()
    child = _spawn_child(tmp_path, port, "block", "start-midrun")
    try:
        observed = _read_observation(child)
        assert observed["execution"] == "RUNNING", observed
        task_id, pre_crash_run_id = observed["taskId"], observed["runId"]
        record = json.loads(next((tmp_path / "state" / "start-queue").glob("*.json")).read_text(encoding="utf-8"))
        assert record["task_id"] == task_id and record["last_state"] == "RUNNING"
    finally:
        child.kill()
        child.communicate(timeout=15)
    # The restart: a fresh backend on the same roots and config, exactly what the
    # launch path builds; the fixture endpoint now answers so the resumed run can end.
    endpoint = FixtureEndpoint(port, "finish")
    try:
        backend = load_native_backend(tmp_path / "runtime-config.json", tmp_path / "state")
        with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
            restored = service.handle(dict(requestId="read", method="workbench.snapshot", payload={}))["result"]
            assert restored["header"]["taskId"] == task_id
            assert restored["header"]["execution"] == "UNKNOWN"
            assert restored["header"]["runId"] == pre_crash_run_id
            assert restored["header"]["recoveryRequired"] is True
            assert restored["availability"] == {"state": "available", "reason": "HISTORY_READ_ONLY"}
            assert [s["taskId"] for s in restored["sessions"]] == [task_id]
            # Explicit resume is the only re-mount path; the ack is queued, not applied.
            resume = service.handle(dict(requestId="resume-1", method="workbench.control", payload=dict(verb="resume")))
            assert resume["ok"] and resume["result"]["state"] == "ACKNOWLEDGED" and not resume["result"]["applied"]
            finished = _wait(service, lambda s: s["header"]["execution"] == "FINISHED", timeout_s=60)
            assert finished["header"]["runId"] == pre_crash_run_id, "re-attach must reuse the SAME run, not admit another"
            assert [s["state"] for s in finished["sessions"] if s["taskId"] == task_id] == ["FINISHED"]
            assert len(endpoint.calls) == 1, "exactly the interrupted turn is re-driven; settled work is never replayed"
            assert len(list((tmp_path / "state" / "start-queue").glob("*.json"))) == 1, "no duplicate admission record"
            # A response-ended task is never re-driven by a second resume.
            again = service.handle(dict(requestId="resume-2", method="workbench.control", payload=dict(verb="resume")))
            assert again.get("ok") is False and again["error"]["code"] == "TASK_ENDED_NEW_ADMISSION_REQUIRED"
    finally:
        endpoint.stop()


def test_a_durably_terminal_task_is_never_remounted_after_a_restart(tmp_path):
    port = FixtureEndpoint.free_port()
    child = _spawn_child(tmp_path, port, "finish", "start-done")
    try:
        observed = _read_observation(child)
        assert observed["execution"] == "FINISHED", observed
        task_id = observed["taskId"]
        record = json.loads((tmp_path / "state" / "start-queue" / (task_id + ".json")).read_text(encoding="utf-8"))
        assert record["last_state"] == "FINISHED" and record["response_ended"] is True, record.get("last_state")
    finally:
        child.kill()
        child.communicate(timeout=15)
    endpoint = FixtureEndpoint(port, "finish")
    try:
        backend = load_native_backend(tmp_path / "runtime-config.json", tmp_path / "state")
        with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
            restored = service.handle(dict(requestId="read", method="workbench.snapshot", payload={}))["result"]
            assert restored["sessions"][0]["state"] == "FINISHED"
            service.handle(dict(requestId="sel", method="workbench.select",
                                payload=dict(sessionId=restored["activeSessionId"])))
            refused = service.handle(dict(requestId="resume", method="workbench.control", payload=dict(verb="resume")))
            assert refused.get("ok") is False and refused["error"]["code"] == "TASK_ENDED_NEW_ADMISSION_REQUIRED"
            time.sleep(1.0)
            assert endpoint.calls == [], "a terminal task must not be re-driven by any restart path"
            assert len(list((tmp_path / "state" / "start-queue").glob("*.json"))) == 1
    finally:
        endpoint.stop()


def test_two_durable_tasks_survive_a_restart_without_duplication_or_redrive(tmp_path):
    port = FixtureEndpoint.free_port()
    child = _spawn_child(tmp_path, port, "finish", "start-a,start-b")
    try:
        observed = _read_observation(child)
        assert observed["execution"] == "FINISHED", observed
        records = sorted((tmp_path / "state" / "start-queue").glob("*.json"))
        assert len(records) == 2
        assert all(json.loads(p.read_text(encoding="utf-8"))["last_state"] == "FINISHED" for p in records)
    finally:
        child.kill()
        child.communicate(timeout=15)
    endpoint = FixtureEndpoint(port, "finish")
    try:
        backend = load_native_backend(tmp_path / "runtime-config.json", tmp_path / "state")
        with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
            restored = service.handle(dict(requestId="read", method="workbench.snapshot", payload={}))["result"]
            assert len(restored["sessions"]) == 2, restored["sessions"]
            assert sorted(s["taskId"] for s in restored["sessions"]) == sorted(
                p.stem for p in (tmp_path / "state" / "start-queue").glob("*.json"))
            assert endpoint.calls == [], "the restart itself must never re-drive any durable task"
    finally:
        endpoint.stop()

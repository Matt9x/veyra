"""New tasks/forks preserve history and get independent real Core admission."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading

from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from test_upg6_native_config import config_value, save_config
from test_upg6_native_backend import wait_snapshot


def test_followup_fork_and_restart_preserve_original_history_and_readable_output(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    requests = []
    class Fixture(BaseHTTPRequestHandler):
        def do_POST(self):
            requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            data = json.dumps(dict(choices=[dict(message=dict(role="assistant", content=f"Public response {len(requests)}"), finish_reason="stop")],
                usage=dict(prompt_tokens=8, completion_tokens=3, total_tokens=11))).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        def log_message(self, *_): pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        configuration = save_config(tmp_path, config_value(workspace, f"http://127.0.0.1:{server.server_port}/v1"))
        def service():
            return DesktopService(state_root=tmp_path / "service", backend=load_native_backend(configuration, tmp_path / "native"))
        with service() as first:
            start = first.handle(dict(requestId="original", method="workbench.start", payload=dict(workspacePath=str(workspace), prompt="Original goal")))
            assert start["ok"]
            original = wait_snapshot(first, lambda s: s["header"]["responseEnded"])
            original_id = original["activeSessionId"]
            artifact = original["artifacts"][0]["artifactId"]
            original_events = [r["eventId"] for r in original["timeline"]["rows"]]
            message = dict(requestId="followup", method="workbench.submitMessage", payload=dict(kind="follow_up", content="A different goal"))
            followup = first.handle(message)
            assert followup["ok"], followup
            assert first.handle(message) == followup
            second = wait_snapshot(first, lambda s: s["header"]["responseEnded"] and s["activeSessionId"] != original_id)
            assert second["header"]["taskId"] != original["header"]["taskId"]
            assert second["lineage"]["parentTaskId"] == original_id
            assert second["lineage"]["kind"] == "follow_up"
            assert "checkpointDigest" in second["lineage"], "Host record binds the checkpoint digest"
            assert len(requests) == 2
            # G04 formal-entry content assertion: the child's FIRST model frame carries the
            # parent's public conversation (user intent + assistant result), the v2
            # advisory sections, and the explicit no-authority boundary statement.
            followup_frame = json.dumps(requests[1])
            assert "Original goal" in followup_frame, "parent USER_INTENT must reach the child frame"
            assert "Public response 1" in followup_frame, "parent assistant result must reach the child frame"
            assert "no approval, permission, budget or settled effect is inherited" in followup_frame
            assert "v2 checkpoint" in followup_frame and "structured sections" in followup_frame
            assert "parent decision" in followup_frame and "parent artifact ref" in followup_frame
            selected = first.handle(dict(requestId="select-original", method="workbench.select", payload=dict(sessionId=original_id)))
            assert selected["ok"], selected
            restored = first.handle(dict(requestId="snapshot", method="workbench.snapshot", payload={}))["result"]
            assert restored["activeSessionId"] == original_id
            assert [r["eventId"] for r in restored["timeline"]["rows"]] == original_events
            read = first.handle(dict(requestId="read", method="workbench.readArtifact", payload=dict(artifactId=artifact)))
            assert read["ok"] and read["result"]["content"] == "Public response 1"
            fork = first.handle(dict(requestId="fork", method="workbench.fork", payload=dict(prompt="Forked new goal", fromEventId=original_events[-1])))
            assert fork["ok"], fork
            third = wait_snapshot(first, lambda s: s["header"]["responseEnded"] and s["activeSessionId"] not in {original_id, second["activeSessionId"]})
            assert len(third["sessions"]) == 3
            assert third["lineage"]["kind"] == "fork"
            assert third["lineage"]["parentTaskId"] == original_id
            assert third["lineage"]["parentEventId"] == original_events[-1]
            assert len(requests) == 3
            # G04 fork-specific content assertion: the fork child ALSO inherits the parent
            # material, while the parent's own timeline stays untouched (branch isolation).
            fork_frame = json.dumps(requests[2])
            assert "Original goal" in fork_frame and "Public response 1" in fork_frame
            assert "no approval, permission, budget or settled effect is inherited" in fork_frame
            # Re-read the parent branch AFTER the fork (not the frozen pre-fork copy): the
            # child's run must not append to or mutate the parent's timeline.
            selected_again = first.handle(dict(requestId="select-original-after-fork",
                method="workbench.select", payload=dict(sessionId=original_id)))
            assert selected_again["ok"], selected_again
            parent_after_fork = first.handle(dict(requestId="snapshot-after-fork",
                method="workbench.snapshot", payload={}))["result"]
            assert [r["eventId"] for r in parent_after_fork["timeline"]["rows"]] == original_events
            assert third["lineage"]["checkpointDigest"] and second["lineage"]["checkpointDigest"], (
                "each child binds the checkpoint digest of the parent state it was forked from")
            assert third["pendingApprovals"] == []
            assert third["header"]["verdict"] == "UNKNOWN"
            hosts = [json.loads(p.read_text(encoding="utf-8")) for p in (tmp_path / "native" / "tasks").glob("*/host.json")]
            assert sorted(h["draft"]["user_intent"] for h in hosts) == ["A different goal", "Forked new goal", "Original goal"]
            assert len(list((tmp_path / "native" / "tasks").glob("*/authority-v05.sqlite3"))) == 3
        with service() as reopened:
            restored = reopened.handle(dict(requestId="restart", method="workbench.snapshot", payload={}))["result"]
            assert len(restored["sessions"]) == 3
            assert restored["header"]["responseEnded"]
            assert len(requests) == 3  # opening history never calls the model
            assert reopened.handle(dict(requestId="select-again", method="workbench.select", payload=dict(sessionId=original_id)))["ok"]
            read = reopened.handle(dict(requestId="read-again", method="workbench.readArtifact", payload=dict(artifactId=artifact)))
            assert read["ok"] and read["result"]["content"] == "Public response 1"
            assert reopened.handle(dict(requestId="restart-ended", method="workbench.control", payload=dict(verb="resume")))["error"]["code"] == "TASK_ENDED_NEW_ADMISSION_REQUIRED"
            assert reopened.handle(dict(requestId="unknown-history", method="workbench.select", payload=dict(sessionId="../../foreign")))["error"]["code"] == "UNKNOWN_SESSION"
            assert len(requests) == 3
    finally:
        server.shutdown()
        server.server_close()
        worker.join(3)


def test_independent_cli_followup_fork_confirmation_and_restart(tmp_path):
    import contextlib
    import hashlib
    import os
    from pathlib import Path
    import subprocess
    import sys
    import time

    from test_gap_g02_confirmation_flow import _chat, _fixture_server
    from zonghe_runtime.runtime.conversation_checkpoint import CHECKPOINT_SIDECAR_NAME

    runtime = Path(__file__).resolve().parents[2]
    state = tmp_path / "host-state"
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "notes.txt").write_text("unchanged", encoding="utf-8")
    server, requests = _fixture_server([
        _chat(text="Parent point two: use the corrected endpoint."),
        _chat(text="Follow-up result"), _chat(text="Fork result"),
    ])
    config = config_value(workspace, f"http://127.0.0.1:{server.server_port}/v1")
    config["capabilities"] = ["read", "write"]
    configuration = save_config(tmp_path, config)
    environment = dict(os.environ, PYTHONPATH=str(runtime / "src"), PYTHONUTF8="1",
                       PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1")
    evidence = Path(os.environ.get("G01_G22_EVIDENCE_DIR", str(tmp_path)))
    operations = []

    def cli(request_id, *arguments, expected=0):
        argv = [sys.executable, "-B", "-m", "zonghe_runtime.runtime.native_cli",
                "--state-root", str(state), "--request-id", request_id, *arguments]
        process = subprocess.run(argv, cwd=runtime, env=environment, capture_output=True, timeout=30)
        reply = json.loads(process.stdout)
        operations.append(dict(request_id=request_id, argv=argv, cwd=str(runtime),
            exit_code=process.returncode, response=reply,
            stdout_sha256=hashlib.sha256(process.stdout).hexdigest(),
            stderr_sha256=hashlib.sha256(process.stderr).hexdigest()))
        (evidence / ("G04-CLI-" + request_id + ".stdout")).write_bytes(process.stdout)
        (evidence / ("G04-CLI-" + request_id + ".stderr")).write_bytes(process.stderr)
        assert process.returncode == expected, (reply, process.stderr)
        return reply

    def snapshot_until(predicate, label):
        deadline = time.monotonic() + 45
        index = 0
        snapshot = None
        while time.monotonic() < deadline:
            reply = cli(label + "-" + str(index), "status")
            snapshot = reply["result"]
            if predicate(snapshot):
                return snapshot
            index += 1
            time.sleep(0.05)
        raise AssertionError(snapshot)

    @contextlib.contextmanager
    def host(label):
        endpoint = state / "local-endpoint.json"
        old_mtime = endpoint.stat().st_mtime_ns if endpoint.exists() else None
        diagnostic = os.environ.get("G01_G22_HOST_DIAGNOSTIC")
        entry = [diagnostic] if diagnostic else ["-m", "zonghe_runtime.desktop.api"]
        process = subprocess.Popen([sys.executable, "-B", *entry,
            "--state-root", str(state), "--runtime-config", str(configuration)],
            cwd=runtime, env=environment, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 20
            while not endpoint.exists() or endpoint.stat().st_mtime_ns == old_mtime:
                assert process.poll() is None, "Host exited during startup"
                assert time.monotonic() < deadline, "Host did not publish local endpoint"
                time.sleep(0.05)
            yield process
        finally:
            process.stdin.close()
            process.stdin = None
            try:
                stdout, stderr = process.communicate(timeout=45)
            except subprocess.TimeoutExpired:
                process.terminate()
                stdout, stderr = process.communicate(timeout=10)
                raise AssertionError("owned Host did not stop after input closed")
            (evidence / ("G04-HOST-" + label + ".stdout")).write_bytes(stdout)
            (evidence / ("G04-HOST-" + label + ".stderr")).write_bytes(stderr)
            assert process.returncode == 0, stderr

    try:
        with host("first"):
            no_parent = cli("no-parent", "message", "follow_up", "continue", expected=2)
            assert no_parent["error"]["code"] == "NO_SESSION"
            started = cli("parent", "start", "--workspace", str(workspace), "read-only: original goal")
            parent_id = started["result"]["taskId"]
            parent = snapshot_until(lambda s: s["activeSessionId"] == parent_id and s["header"]["responseEnded"], "parent-ready")
            parent_events = [row["eventId"] for row in parent["timeline"]["rows"]]
            parent_run = parent["header"]["runId"]
            children = []
            for kind in ("follow_up", "fork"):
                if kind == "fork":
                    assert cli("select-parent", "select", parent_id)["ok"]
                    invalid = cli("bad-anchor", "fork", "--from-event", "not-an-event", expected=2)
                    assert invalid["error"]["code"] == "UNKNOWN_HISTORY_EVENT"
                    started = cli("fork-child", "fork", "--prompt", "修改 `notes.txt`；按父任务第二点继续")
                else:
                    started = cli("follow-child", "message", "follow_up", "修改 `notes.txt`；按父任务第二点继续")
                child_id = started["result"]["taskId"]
                pending = snapshot_until(lambda s: s.get("pendingDraft") is not None
                    and s["pendingDraft"]["draftId"] == child_id, kind + "-draft")["pendingDraft"]
                before_calls = len(requests)
                unbound = cli(kind + "-unbound", "confirm-draft", child_id, pending["digest"], "accept", expected=2)
                assert unbound["error"]["code"] == "DRAFT_DISPLAY_BINDING_REQUIRED"
                stale = cli(kind + "-stale", "confirm-draft", child_id, pending["digest"], "accept",
                    "--display-binding", "sha256:" + "0" * 64, expected=2)
                assert stale["error"]["code"] == "DRAFT_CONFIRMATION_STALE"
                assert len(requests) == before_calls
                accepted = cli(kind + "-confirm", "confirm-draft", child_id, pending["digest"], "accept",
                    "--display-binding", pending["confirmationBinding"])
                assert accepted["ok"], accepted
                child = snapshot_until(lambda s: s["activeSessionId"] == child_id
                    and s["header"]["responseEnded"], kind + "-done")
                assert child_id != parent_id and child["header"]["runId"] != parent_run
                assert child["lineage"]["kind"] == kind and child["lineage"]["parentTaskId"] == parent_id
                assert child["lineage"]["parentRunId"] == parent_run and child["lineage"]["checkpointDigest"]
                frame = json.dumps(requests[-1], ensure_ascii=False)
                assert "original goal" in frame and "Parent point two: use the corrected endpoint." in frame
                assert "no approval, permission, budget or settled effect is inherited" in frame
                checkpoint_path = state / "tasks" / child_id.removeprefix("desktop-") / CHECKPOINT_SIDECAR_NAME
                checkpoint_bytes = checkpoint_path.read_bytes()
                checkpoint = json.loads(checkpoint_bytes)
                assert checkpoint["digest"] == child["lineage"]["checkpointDigest"]
                assert checkpoint["parent_task_id"] == parent_id and checkpoint["parent_run_id"] == parent_run
                children.append((child, checkpoint_path, checkpoint_bytes))
            assert len(requests) == 3
            assert len(list(state.glob("tasks/*/authority-v05.sqlite3"))) == 3
        with host("reopened"):
            restored = snapshot_until(lambda s: s["activeSessionId"] == children[-1][0]["activeSessionId"], "reopened")
            assert restored["lineage"] == children[-1][0]["lineage"]
            for child, path, original in children:
                assert path.read_bytes() == original
            assert cli("select-restored-parent", "select", parent_id)["ok"]
            parent_again = cli("parent-after-restart", "status")["result"]
            assert [row["eventId"] for row in parent_again["timeline"]["rows"]] == parent_events
            refused = cli("resume-ended", "resume", expected=2)
            assert refused["error"]["code"] == "TASK_ENDED_NEW_ADMISSION_REQUIRED"
            unknown = cli("unknown-session", "select", "../../foreign", expected=2)
            assert unknown["error"]["code"] == "UNKNOWN_SESSION"
            assert len(requests) == 3
        assert (workspace / "notes.txt").read_text(encoding="utf-8") == "unchanged"
    finally:
        (evidence / "G04-CLI-OPERATIONS.json").write_text(json.dumps(operations, ensure_ascii=False, indent=2), encoding="utf-8")
        server.shutdown()
        server.server_close()

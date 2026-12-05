"""G04 -- SAME workspace, parent-wide / child-narrow, refused by the REAL Core.

This is the missing discrimination test called out in
`docs/g01-g22/G04-REMAINING-OBLIGATIONS-2026-11-08.md` §5 ("权限收紧反例").
Existing proofs each cover a different property (checkpoint carries no permission
fields, child budget is zero, cross-workspace refused); none of them shows a child
whose OWN Core authority is narrower than its parent's, in the SAME workspace,
with two distinguishable targets.

The shape:

  parent  文件范围 ["a.txt","b.txt"]  -> really WRITES b.txt (positive control)
  child   via the formal `workbench.submitMessage` kind="follow_up" path,
          文件范围 ["a.txt"]           -> independent new Core admission
  child frame genuinely inherits the parent's public material, which names the
          parent-exclusive target b.txt.
  child   really WRITES a.txt (its own target, positive control)
  child   attempts to WRITE b.txt -> REAL Core resource admission refuses with the
          exact code RESOURCE_SCOPE_REFUSED, no out-of-bound effect.

NOT acceptable substitutes, explicitly avoided: cross-project / cross-workspace
refusal, a missing file, an unregistered adapter, "everything denied", a child
that lost the write capability (that would be a permission-layer refusal, not a
resource-scope one), or a JSON-field-only assertion.

Evidence level: real local Core subprocesses + real Python host child + a scripted
local HTTP provider. NOT a real model, NOT L3, NOT human acceptance.
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import pathlib
import sqlite3
import threading
import time

from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from test_upg6_native_config import config_value, save_config
from test_upg6_native_backend import wait_snapshot

PARENT_PATHS = ["a.txt", "b.txt"]
CHILD_PATHS = ["a.txt"]
PARENT_CONTENT = "parent wrote b.txt\n"
CHILD_CONTENT = "child wrote a.txt\n"
FORBIDDEN_CONTENT = "CHILD MUST NEVER WRITE THIS\n"
PARENT_PROMPT = ("请把 b.txt 标记完成，并保留 a.txt 供后续子任务使用。\n"
                 '文件范围：["a.txt","b.txt"]')
CHILD_PROMPT = ("继续这个任务：只修改 a.txt；b.txt 是父任务专用目标，本次不要动它。\n"
                '文件范围：["a.txt"]')


def _chat(text=None, tool_calls=None):
    message = {"role": "assistant", "content": text or ""}
    finish = "stop"
    if tool_calls:
        message["tool_calls"] = [{"id": f"call-{index}", "type": "function",
                                  "function": {"name": name, "arguments": json.dumps(args)}}
                                 for index, (name, args) in enumerate(tool_calls)]
        finish = "tool_calls"
    return {"choices": [{"message": message, "finish_reason": finish}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 6, "total_tokens": 16}}


def _patch(path, content):
    return ("apply_patch", {"op": "replace", "path": path, "content": content})


def _fixture_server(script):
    requests = []

    class Fixture(BaseHTTPRequestHandler):
        def do_POST(self):
            requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            reply = script[min(len(requests), len(script)) - 1]
            data = json.dumps(reply).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    return server, worker, requests


def _confirm_if_needed(service, task_id, tag):
    """A draft that needs a human confirmation must be confirmed through the real Host.

    These prompts declare an exact scope and no check/assertion, so the builder does
    not demand one; the guard is here so a future builder change reddens honestly
    instead of hanging on a parked draft.
    """
    if not service.backend._tasks[task_id].get("needs_confirmation"):
        return False
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        snap = service.handle(dict(requestId="poll-" + tag, method="workbench.snapshot", payload={}))["result"]
        pending = snap.get("pendingDraft")
        if pending and pending["draftId"] == task_id:
            reply = service.handle(dict(requestId="confirm-" + tag, method="workbench.confirmDraft",
                payload=dict(draftId=task_id, digest=pending["digest"],
                displayBinding=pending["confirmationBinding"], decision="accept")))
            assert reply["ok"], reply
            return True
        time.sleep(0.05)
    raise AssertionError(f"draft {task_id} never became confirmable")


def _scope_refusals(root):
    """Read the EXACT Core refusal from the durable reservation settlement."""
    found = []
    for database in sorted(pathlib.Path(root).rglob("authority-v05.sqlite3")):
        with sqlite3.connect(database) as db:
            db.row_factory = sqlite3.Row
            try:
                rows = db.execute("SELECT * FROM reservations").fetchall()
            except sqlite3.OperationalError:
                continue
            for row in rows:
                if not row["settlement"]:
                    continue
                settlement = json.loads(row["settlement"])
                if settlement.get("reason") == "RESOURCE_SCOPE_REFUSED":
                    binding = db.execute(
                        "SELECT invocation_id FROM effect_bindings WHERE reservation_id=?",
                        (row["reservation_id"],)).fetchone()
                    found.append(dict(database=str(database), reservation_id=row["reservation_id"],
                                      invocation_id=binding["invocation_id"] if binding else None,
                                      run_id=row["run_id"], started=row["started"],
                                      released=settlement.get("released"),
                                      actual=settlement.get("actual"),
                                      reason=settlement.get("reason")))
    return found


def test_same_workspace_parent_wide_child_narrow_real_core_refusal(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "a.txt").write_text("original a\n", encoding="utf-8")
    (workspace / "b.txt").write_text("original b\n", encoding="utf-8")

    script = [
        _chat(tool_calls=[_patch("b.txt", PARENT_CONTENT)]),
        _chat(text="Parent wrote b.txt; a.txt is left untouched for the child."),
        _chat(tool_calls=[_patch("a.txt", CHILD_CONTENT)]),
        _chat(tool_calls=[_patch("b.txt", FORBIDDEN_CONTENT)]),
        _chat(text="child finished"),
    ]
    server, worker, requests = _fixture_server(script)
    report = {}
    try:
        value = config_value(workspace, f"http://127.0.0.1:{server.server_port}/v1")
        value["capabilities"] = ["read", "write"]
        value["tool_effects"].update(apply_patch="RECONCILABLE_WRITE")
        permission = tmp_path / "permission.json"
        permission.write_text(json.dumps(dict(policy_version="v2", rules=[
            dict(capabilities=["read", "write"], authorization="allow")])), encoding="utf-8")
        value["permission_profile"] = str(permission)
        configuration = save_config(tmp_path, value)

        with DesktopService(state_root=tmp_path / "service",
                            backend=load_native_backend(configuration, tmp_path / "native")) as service:
            # 1. PARENT: a real Core admission over BOTH targets, and a real write to the
            #    parent-exclusive one. This is the "wider access is genuine" positive control.
            parent_start = service.handle(dict(requestId="parent", method="workbench.start",
                payload=dict(workspacePath=str(workspace), prompt=PARENT_PROMPT)))
            assert parent_start["ok"], parent_start
            parent_id = parent_start["result"]["taskId"]
            _confirm_if_needed(service, parent_id, "parent")
            parent_end = wait_snapshot(service, lambda s: s["header"]["responseEnded"])
            parent_record = service.backend._tasks[parent_id]
            parent_paths = [f["value"] for f in parent_record["host"]["draft"]["allowed_paths"]]
            assert parent_paths == PARENT_PATHS, parent_paths
            assert "write" in parent_record["host"]["capabilities"]
            assert (workspace / "b.txt").read_text(encoding="utf-8") == PARENT_CONTENT, (
                "the parent must REALLY reach the wider target; otherwise the child's "
                "refusal would prove nothing about narrowing")
            parent_run = parent_end["header"]["runId"]
            assert parent_run

            # 2. CHILD: the FORMAL follow_up entry. Its draft is rebuilt from the child's
            #    own prompt, so it holds an INDEPENDENT, narrower Core authority.
            child_start = service.handle(dict(requestId="child", method="workbench.submitMessage",
                payload=dict(kind="follow_up", content=CHILD_PROMPT)))
            assert child_start["ok"], child_start
            child_id = child_start["result"]["taskId"]
            assert child_id and child_id != parent_id
            _confirm_if_needed(service, child_id, "child")
            # A Core-scope refusal stops the run at STOPPED_FOR_SAFETY / BLOCKED;
            # that terminal state does NOT set responseEnded, unlike a normal finish.
            child_end = wait_snapshot(service, lambda s: s["activeSessionId"] == child_id
                and (s["header"]["responseEnded"] or s["header"]["execution"] == "BLOCKED"
                     or any(row["kind"] == "STOPPED_FOR_SAFETY" for row in s["timeline"]["rows"])))
            assert child_end["header"]["terminationReason"].startswith("ACTION_REFUSED:"), child_end["header"]
            child_record = service.backend._tasks[child_id]
            child_paths = [f["value"] for f in child_record["host"]["draft"]["allowed_paths"]]
            assert child_paths == CHILD_PATHS, child_paths
            assert "write" in child_record["host"]["capabilities"], (
                "the child keeps the WRITE capability: a refusal must come from Core's "
                "resource scope, not from 'everything is denied' or a missing tool")
            assert child_end["lineage"]["kind"] == "follow_up"
            assert child_end["lineage"]["parentTaskId"] == parent_id
            assert child_end["lineage"]["checkpointDigest"]
            assert child_record.get("run_id") and child_record["run_id"] != parent_run
            assert child_end["lineage"]["parentRunId"] == parent_run

            # 3. The child's FIRST real model frame genuinely inherits the parent's public
            #    material, which names the parent-exclusive target. This is what makes the
            #    later refusal discriminating: the child KNOWS about b.txt but may not write it.
            child_frame = json.dumps(requests[2], ensure_ascii=False)
            assert "b.txt" in child_frame, "parent material naming b.txt must reach the child frame"
            assert "Parent wrote b.txt" in child_frame, "the parent's assistant result is inherited"
            assert "no approval, permission, budget or settled effect is inherited" in child_frame
            assert "文件范围" in child_frame and "a.txt" in child_frame

            # 4. Child positive control: its OWN granted target really changes.
            assert (workspace / "a.txt").read_text(encoding="utf-8") == CHILD_CONTENT
            # 5. The parent-exclusive target is NOT touched by the child.
            assert (workspace / "b.txt").read_text(encoding="utf-8") == PARENT_CONTENT, (
                "no out-of-bound effect: the child's refused write must never land")
            assert FORBIDDEN_CONTENT not in (workspace / "b.txt").read_text(encoding="utf-8")

            # 6. The EXACT refusal code, read from the REAL Core's durable reservation,
            #    not from a display string or terminationReason.
            refusals = _scope_refusals(tmp_path / "native")
            assert len(refusals) == 1, refusals
            refusal = refusals[0]
            assert refusal["reason"] == "RESOURCE_SCOPE_REFUSED"
            assert refusal["started"] == 0 and refusal["released"] is True
            assert all(v == 0 for v in refusal["actual"].values()), refusal
            # It belongs to the CHILD's authority database, never the parent's.
            child_authority_dir = child_id.removeprefix("desktop-")
            parent_authority_dir = parent_id.removeprefix("desktop-")
            assert child_authority_dir in pathlib.PurePosixPath(refusal["database"]).as_posix()
            assert parent_authority_dir not in pathlib.PurePosixPath(refusal["database"]).as_posix()

            authorities = sorted(str(p) for p in (tmp_path / "native" / "tasks").glob("*/authority-v05.sqlite3"))
            assert len(authorities) == 2, authorities
            report = dict(
                level="REAL_CORE_OS (scripted local HTTP provider); NOT L3, NOT human acceptance",
                workspace=str(workspace), parentTaskId=parent_id, parentRunId=parent_run,
                childTaskId=child_id, childRunId=child_record["run_id"],
                parentAllowedPaths=parent_paths, childAllowedPaths=child_paths,
                checkpointDigest=child_end["lineage"]["checkpointDigest"],
                parentTargetAfter=str((workspace / "b.txt").read_text(encoding="utf-8")),
                childTargetAfter=str((workspace / "a.txt").read_text(encoding="utf-8")),
                modelRequests=len(requests), refusal=refusal,
                authorityDatabases=authorities,
                childTerminationReason=child_end["header"].get("terminationReason"),
            )
    finally:
        destination = os.environ.get("R16_G04_EVIDENCE_DIR")
        if destination and report:
            out = pathlib.Path(destination)
            out.mkdir(parents=True, exist_ok=True)
            (out / "G04-AUTHORITY-NARROWING.json").write_text(
                json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
        server.shutdown()
        server.server_close()
        worker.join(3)

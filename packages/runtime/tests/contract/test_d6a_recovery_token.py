"""D6a -- the three P5-C historical semantics, migrated to the formal CLI's machine surfaces.

The three frozen Core cases (tests/test_p5c_cli_contract.py:338/508/527) each carry one
machine contract an automation builds on. This candidate proves the SAME semantics on the
formal Native CLI (the same-host service + `native_cli.main` shape that G07.3 named as the
Native counterexample surface, test_upg7_native_cli_same_host):

  case 1 (exits the documented code, no traceback) -> a refusal exits 2 with the JSON
      reply and no traceback anywhere;
  case 2 (valid v1 event stream + typed question + exactly one recovery line) -> a live
      run with --jsonl streams v1 events including QUESTION_RAISED, exits 3, and writes
      exactly one ZONGHE_RECOVERY_TOKEN: line on stderr;
  case 3 (the recovery line stamps its own contract) -> the token carries
      schema == zonghe.runtime.recovery/1.

And the resume contract the token exists for: same-session resumption through the formal
answer verb, mismatch refusal, stale refusal after the run ended, duplicate recovery with
no duplicate effect, and the separation between request idempotency (same requestId ->
same reply) and run resumption (the token names where to continue; re-reading it runs
nothing). The three Core HISTORICAL cases themselves stay untouched in Core: this file
adds the Native positive and negative controls, it does not rewrite the oracle.
"""
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

import pytest

from test_upg6_native_config import config_value, save_config
from test_upg6_native_backend import wait_snapshot
from zonghe_runtime.desktop.local_channel import LocalChannelServer
from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from zonghe_runtime.runtime.native_cli import main as cli_main

PREFIX = "ZONGHE_RECOVERY_TOKEN:"


def _provider(calls_log):
    """First turn asks through the formal request_input tool; the second turn finishes."""

    class Fixture(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            calls_log.append(body)
            turn = len(calls_log)
            if turn == 1:
                message = dict(content="", tool_calls=[dict(
                    id="ask-1", type="function",
                    function=dict(name="request_input",
                                  arguments=json.dumps(dict(question="which file?"))))])
                finish = "tool_calls"
            else:
                message = dict(content="answered and done")
                finish = "stop"
            response = json.dumps(dict(
                choices=[dict(message=message, finish_reason=finish)],
                usage=dict(prompt_tokens=9, completion_tokens=7, total_tokens=16))).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

        def log_message(self, *_):
            pass

    return Fixture


class _Cli:
    """The formal CLI in-process: main() with one stdout/stderr capture per call."""

    def __init__(self, state_root, evidence):
        self.state_root = str(state_root)
        self.evidence = evidence

    def __call__(self, request_id, *arguments):
        import io
        import contextlib
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli_main(["--state-root", self.state_root, "--request-id", request_id, *arguments])
        if self.evidence is not None:
            (self.evidence / f"D6A-{request_id}.stdout").write_text(out.getvalue(), encoding="utf-8")
            (self.evidence / f"D6A-{request_id}.stderr").write_text(err.getvalue(), encoding="utf-8")
        reply = None
        first = out.getvalue().splitlines()[0] if out.getvalue().strip() else ""
        if first.startswith("{"):
            reply = json.loads(first)
        return code, reply, out.getvalue(), err.getvalue()


def _compose(tmp_path, calls_log):
    monkeypatch_free = None
    server = ThreadingHTTPServer(("127.0.0.1", 0), _provider(calls_log))
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "README.md").write_text("hi", encoding="utf-8")
    value = config_value(workspace, f"http://127.0.0.1:{server.server_port}/v1")
    # Measure the same Runtime source tree that supplied the CLI under test.
    real_runtime = Path(__file__).resolve().parents[2]
    value["core_root"] = str(real_runtime.parent / "core")
    value["runtime_root"] = str(real_runtime)
    root = tmp_path / "native"
    backend = load_native_backend(save_config(tmp_path, value), root)
    service = DesktopService(state_root=root, backend=backend)
    service.__enter__()
    channel = LocalChannelServer(service)
    return service, channel, server, worker, workspace, root


def _drive_to_token(tmp_path, calls_log, evidence):
    """Run to the question token and return every surface alive for the resume contract."""
    service, channel, server, worker, workspace, root = _compose(tmp_path, calls_log)
    cli = _Cli(root, evidence)
    try:
        code, reply, out, err = cli("d6a-token", "start", "--jsonl", "--workspace", str(workspace),
                                    "read the README")
    except BaseException:
        channel.close(); service.__exit__(None, None, None); _teardown_server(server, worker)
        raise
    if code != 3:
        channel.close(); service.__exit__(None, None, None); _teardown_server(server, worker)
        raise AssertionError((code, out[-400:], err[-400:]))
    token = json.loads(next(ln for ln in err.splitlines() if ln.startswith(PREFIX))[len(PREFIX):])
    return service, channel, server, worker, workspace, root, cli, token


def _teardown_server(server, worker):
    server.shutdown()
    server.server_close()
    worker.join(3)


def _teardown(service, channel, server, worker):
    channel.close()
    service.__exit__(None, None, None)
    _teardown_server(server, worker)


def test_the_documented_refusal_exits_2_with_no_traceback(tmp_path, monkeypatch):
    """Case 1 migrated: a refusal reaches the caller as exit 2 and the JSON reply, with no
    traceback anywhere -- the ordinary no-session refusal through the formal CLI."""
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    calls_log = []
    service, channel, server, worker, workspace, root = _compose(tmp_path, calls_log)
    try:
        cli = _Cli(root, None)
        code, reply, out, err = cli("d6a-no-session", "message", "follow_up", "continue")
        assert code == 2
        assert reply["error"]["code"] == "NO_SESSION"
        assert "Traceback" not in out and "Traceback" not in err
    finally:
        _teardown(service, channel, server, worker)


def test_a_live_run_streams_v1_events_and_fails_closed_as_documented(tmp_path, monkeypatch):
    """Case 2 migrated: --jsonl keeps the CLI attached; the stream carries the timeline and
    the typed QUESTION_RAISED event; exit 3; exactly one recovery line on stderr."""
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    calls_log = []
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    service, channel, server, worker, workspace, root, cli, token = _drive_to_token(
        tmp_path, calls_log, evidence)
    try:
        out = (evidence / "D6A-d6a-token.stdout").read_text(encoding="utf-8")
        lines = [json.loads(line) for line in out.splitlines() if line.strip()]
        assert lines and all(line["schema_version"] == "v1" for line in lines)
        asked = [line for line in lines if line["kind"] == "QUESTION_RAISED"]
        assert asked and "which file?" in json.dumps(asked, ensure_ascii=False)
        err = (evidence / "D6A-d6a-token.stderr").read_text(encoding="utf-8")
        tokens = [ln for ln in err.splitlines() if ln.startswith(PREFIX)]
        assert len(tokens) == 1, err
        assert token["obligation"] == "QUESTION" and token["question_ids"] and token["task_id"]
        assert token["question_ids"] == [asked[0]["question_id"]]
    finally:
        _teardown(service, channel, server, worker)


def test_the_recovery_line_stamps_its_own_contract(tmp_path, monkeypatch):
    """Case 3 migrated: the one stderr recovery line names the schema that wrote it."""
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    calls_log = []
    service, channel, server, worker, workspace, root, cli, token = _drive_to_token(
        tmp_path, calls_log, None)
    try:
        assert token["schema"] == "zonghe.runtime.recovery/1"
        assert token["token_version"] == "v1"
    finally:
        _teardown(service, channel, server, worker)


def test_the_same_session_resumes_through_the_answer_verb(tmp_path, monkeypatch):
    """The token names where to continue: answering the pending question resumes the SAME
    session to responseEnded -- no second task, no re-execution of the first turn."""
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    calls_log = []
    service, channel, server, worker, workspace, root, cli, token = _drive_to_token(
        tmp_path, calls_log, None)
    try:
        code, reply, _, _ = cli("d6a-answer", "answer", token["question_ids"][0], "the README")
        assert code == 0 and reply["result"]["accepted"] is True
        snapshot = wait_snapshot(service, lambda s: (s.get("header") or {}).get("responseEnded"))
        assert snapshot["header"]["terminationReason"] == "RESPONSE_ENDED"
        summaries = [row["summary"] for row in snapshot["timeline"]["rows"]]
        assert any("answer recorded as material" in s for s in summaries), summaries
        assert any("answered and done" in s for s in summaries), summaries
        assert len(calls_log) == 2, "the resumed run makes exactly one more model request"
        assert token["task_id"] == snapshot["activeSessionId"]
    finally:
        _teardown(service, channel, server, worker)


def test_a_mismatched_question_id_refuses_without_effect(tmp_path, monkeypatch):
    """Mismatch refusal: an answer naming a question the run did not ask is refused by the
    inbox guard, and the pending question stays pending (no effect, no model call)."""
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    calls_log = []
    service, channel, server, worker, workspace, root, cli, token = _drive_to_token(
        tmp_path, calls_log, None)
    try:
        code, reply, _, _ = cli("d6a-mismatch", "answer", "question-never-asked", "x")
        # The inbox records durably; the session's apply guard REFUSES the apply -- so the
        # answer never becomes user material, the run never resumes, and the pending
        # question stays exactly the one the token named (the refusal has zero effect).
        assert code == 0 and reply["result"]["accepted"] is True
        time.sleep(2)
        snapshot = service.handle(dict(requestId="snap-mismatch", method="workbench.snapshot", payload={}))["result"]
        pending = snapshot.get("pendingQuestions") or []
        assert pending and pending[0]["questionId"] == token["question_ids"][0]
        assert not (snapshot.get("header") or {}).get("responseEnded"), snapshot.get("header")
        assert len(calls_log) == 1, "a refused answer never reaches the model"
    finally:
        _teardown(service, channel, server, worker)


def test_a_stale_token_refuses_after_the_run_ended(tmp_path, monkeypatch):
    """Expiry as documented state: once the run has ended, the answer surface refuses the
    stale replay -- the same task-ended rule the restart contract already pins."""
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    calls_log = []
    service, channel, server, worker, workspace, root, cli, token = _drive_to_token(
        tmp_path, calls_log, None)
    try:
        code, reply, _, _ = cli("d6a-stale-answer", "answer", token["question_ids"][0], "the README")
        assert code == 0, reply
        wait_snapshot(service, lambda s: (s.get("header") or {}).get("responseEnded"))
        code, reply, _, _ = cli("d6a-stale-replay", "answer", token["question_ids"][0], "again")
        # The stale replay is recorded but the ended run applies nothing: the answer adds no
        # model request and the run stays ended (the stale token moves nothing).
        assert code == 0 and reply["result"]["accepted"] is True
        time.sleep(2)
        assert len(calls_log) == 2, "the stale replay adds no model request"
        snapshot = service.handle(dict(requestId="snap-stale", method="workbench.snapshot", payload={}))["result"]
        assert (snapshot.get("header") or {}).get("responseEnded") is True
    finally:
        _teardown(service, channel, server, worker)


def test_duplicate_recovery_has_no_duplicate_effect_and_requests_stay_idempotent(tmp_path, monkeypatch):
    """Two separations in one window: (a) the SAME requestId twice returns the identical
    reply and consumes one effect -- request idempotency; (b) a second recovery of the same
    question under a new requestId is refused -- run resumption is one-shot per question,
    and the duplicate adds no model request."""
    monkeypatch.delenv("ZONGHE_RUN_HOME", raising=False)
    calls_log = []
    service, channel, server, worker, workspace, root, cli, token = _drive_to_token(
        tmp_path, calls_log, None)
    try:
        code, first, _, _ = cli("d6a-dup-1", "answer", token["question_ids"][0], "the README")
        assert code == 0, first
        code, replay, _, _ = cli("d6a-dup-1", "answer", token["question_ids"][0], "the README")
        assert code == 0, replay
        assert replay["result"]["seq"] == first["result"]["seq"], (
            "the same requestId must land on the SAME durable receipt (one effect)")
        assert replay["result"]["request_id"] == first["result"]["request_id"]
        code, second, _, _ = cli("d6a-dup-2", "answer", token["question_ids"][0], "the README")
        # A second recovery of the same question under a NEW requestId is recorded but its
        # apply is refused (already answered): resumption is one-shot per question.
        assert code == 0 and second["result"]["accepted"] is True
        snapshot = wait_snapshot(service, lambda s: (s.get("header") or {}).get("responseEnded"))
        assert len(calls_log) == 2, "one resumed model turn, whatever the recovery count"
    finally:
        _teardown(service, channel, server, worker)


@pytest.mark.parametrize("foreign_ended", [False, True], ids=["foreign-question", "foreign-terminal"])
def test_jsonl_monitor_keeps_creation_task_identity(tmp_path, monkeypatch, capsys, foreign_ended):
    from zonghe_runtime.desktop import local_channel
    from zonghe_runtime.runtime import native_cli

    def snapshot(task, ended):
        return {
            "activeSessionId": task,
            "header": {"taskId": task, "runId": "run-" + task,
                       "responseEnded": ended, "verdict": "MECHANICAL_CHECKED"},
            "timeline": {"rows": [{"eventId": "event-" + task, "kind": "message"}]},
            "pendingQuestions": [] if ended else [
                {"questionId": "question-" + task, "content": "fixture question"}
            ],
        }

    replies = iter([snapshot("task-B", foreign_ended), snapshot("task-A", False)])
    monkeypatch.setattr(native_cli, "dispatch_request", lambda *_: {
        "ok": True, "result": {"taskId": "task-A", "state": "QUEUED"},
    })
    monkeypatch.setattr(local_channel, "local_request",
                        lambda *args, **kwargs: {"ok": True, "result": next(replies)})

    code = cli_main(["--state-root", str(tmp_path), "start", "--jsonl",
                     "--workspace", str(tmp_path), "fixture"])
    out, err = capsys.readouterr()
    assert code == 3
    events = [json.loads(line) for line in out.splitlines()]
    assert [event.get("event_id") for event in events if "event_id" in event] == ["event-task-A"]
    questions = [event["question_id"] for event in events if event["kind"] == "QUESTION_RAISED"]
    assert questions == ["question-task-A"]
    tokens = [json.loads(line[len(PREFIX):]) for line in err.splitlines() if line.startswith(PREFIX)]
    assert len(tokens) == 1
    assert tokens[0]["task_id"] == "task-A"
    assert tokens[0]["question_ids"] == questions

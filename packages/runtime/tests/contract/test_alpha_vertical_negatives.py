"""Real Core/SQLite dispatcher controls; disposable fault injection is explicit."""
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys

import pytest

from zonghe_runtime.desktop.task_drafts import build_task_draft, draft_digest
from zonghe_runtime.runtime.native_commands import NativeCommandConfig
from zonghe_runtime.runtime.native_verification import NativeVerificationDispatcher
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds, CoreV05Refused
from zonghe_runtime.runtime.session import RuntimeSession

RUNTIME = Path(__file__).resolve().parents[2]
CORE = RUNTIME.parent / "core"


def new_session(root, protected=False, timeout_case=False):
    workspace = root / "workspace"
    (workspace / "src").mkdir(parents=True)
    (workspace / "tests").mkdir()
    (workspace / "src/app.py").write_text("value = 1\n", encoding="utf-8")
    (workspace / "tests/test_app.py").write_text("assert True\n", encoding="utf-8")
    (workspace / "check.py").write_text("from pathlib import Path\np=Path('count.txt')\np.write_text(str(int(p.read_text())+1) if p.exists() else '1')\nprint('actual check')\n", encoding="utf-8")
    if timeout_case:
        with (workspace / "check.py").open("a", encoding="utf-8") as stream:
            stream.write("import time\ntime.sleep(15)\n")
    prompt = '修改 src/app.py。\n文件范围：["src/app.py"]\n验收命令：["python","-B","check.py"]\n预期退出码：0'
    if protected:
        prompt = '先阅读 tests/test_app.py，不得修改测试。\n' + prompt
    draft = build_task_draft(task_id="alpha02-negative", workspace=workspace, prompt=prompt).draft
    if timeout_case:
        draft["verification_plan"][0]["value"]["timeout_s"] = 5
    artifacts = root / "runtime/artifacts"
    artifacts.mkdir(parents=True)
    env = {key: os.environ[key] for key in ("SystemRoot", "WINDIR", "TEMP", "TMP") if key in os.environ}
    env["PYTHONPATH"] = str(CORE / "src")
    identity = json.loads(subprocess.check_output([sys.executable, "-B", "-m", "veritas.zr_abi_v05",
        "--workspace-identity", str(workspace)], env=env))
    executable = str(Path(sys.executable).resolve())
    command = NativeCommandConfig(executables=(("python", executable),), max_timeout_s=30)
    host = dict(task_id="alpha02-negative", workspace_id=identity["workspace_id"], draft=draft,
        confirmation=dict(confirmation_id="labelled-fixture", draft_digest=draft_digest(draft),
            confirmed_by="synthetic-test-operator", confirmed_by_user=True),
        workspace_registry_path=str(root / "registry.sqlite3"), entry_qualification="offline_disposable_v05",
        runtime_source_root=None, holder="alpha02-negative-fixture", lease_expires_at="2999-01-01T00:00:00Z",
        budget=dict(requests=20, tool_calls=20, tokens=100000, output_bytes=1000000, wall_seconds=1000),
        capabilities=["read", "write", "command"], artifact_root=str(artifacts),
        command_executables=dict(command.executables), tool_effects={"run_tests": "NON_IDEMPOTENT_COMMAND",
            "run_command": "NON_IDEMPOTENT_COMMAND", "apply_patch": "RECONCILABLE_WRITE", "read_file": "PURE_READ"})
    host_path = root / "host.json"
    host_path.write_text(json.dumps(host), encoding="utf-8")
    profile = root / "permissions.json"
    profile.write_text(json.dumps(dict(policy_version="v2", rules=[
        dict(capabilities=["read", "write"], authorization="allow"),
        dict(capabilities=["command"], authorization="prompt")])), encoding="utf-8")
    session = RuntimeSession(core_root=CORE, runtime_root=RUNTIME, workspace=workspace, meta_root=root / "core",
        run_home=root / "runtime", native_host_config=host_path, permission_profile=profile,
        use_workspace_catalogue=True, native_command_config=command,
        tool_call_bounds=ResourceBounds(requests=0, tool_calls=1, tokens=0, output_bytes=65536, wall_seconds=30))
    session.open(spec_ref="alpha02-negative", idempotency_key="native")
    return session, workspace


@pytest.mark.parametrize("case", ["deny", "cancel", "pause", "unknown_checkpoint", "expired_approval", "invalid_owner",
                                 "stale_evidence", "duplicate", "protected", "pause_at_factory"])
def test_formal_dispatch_never_upgrades_invalid_control_or_replays(tmp_path, case):
    session, workspace = new_session(tmp_path, protected=case == "protected")
    observed = {"case": case, "operator": "labelled-synthetic-test-operator"}
    dispatcher = NativeVerificationDispatcher(session)
    try:
        if case in {"cancel", "pause"}:
            from zonghe_runtime.runtime.inbox import InboxKind
            inbox = session.attach_inbox()
            receipt, refusal = inbox.submit(request_id="actual-control", kind=InboxKind.CONTROL,
                content=case, payload=dict(verb=case))
            assert receipt is not None and refusal is None
            assert session.execution_control == "running"  # queued, not yet applied on Owner
            observed["result"] = dispatcher.run("negative")
            assert observed["result"]["reason"] == "USER_CONTROL_STOP"
        elif case == "unknown_checkpoint":
            state = dispatcher.prepare("negative")
            state["checks"][0]["state"] = "DISPATCHING"
            dispatcher.persist("negative", state)
            first = dispatcher.run("negative")
            second = dispatcher.run("negative")
            observed.update(first=first, second=second)
            assert first["state"] == second["state"] == "OUTCOME_UNKNOWN"
        elif case == "protected":
            result = dispatcher.run("negative")
            observed["result"] = result
            assert result["state"] == "REFUSED"
            assert result["checks"][0]["reason"] == "RUNTIME_PROCESS_SCOPE_UNPROVEN"
            assert not session.core.list_approvals()
            assert session.core.budget_view()["occupied"]["tool_calls"] == 0
        else:
            first = dispatcher.run("negative")
            observed["first"] = first
            assert first["state"] == "WAITING_FOR_APPROVAL", first
            approval = session.core.list_approvals()[0]
            database = tmp_path / "core/authority-v05.sqlite3"
            if case == "deny":
                session.core.host_decide_approval(approval.request_id, decision="deny")
                # Existing legacy dispatcher exposes Core's closed reservation
                # refusal as an exception. Preserve that fact; do not call it a
                # clean REFUSED projection or alter the Core contract to hide it.
                with pytest.raises(CoreV05Refused, match="^RESERVATION_NOT_DISPATCHABLE$"):
                    dispatcher.run("negative")
                observed["dispatch_refusal"] = "RESERVATION_NOT_DISPATCHABLE"
                observed["repeated"] = dispatcher.run("negative")
                assert observed["repeated"]["state"] == "OUTCOME_UNKNOWN"
                assert session.core.list_approvals()[0].status == "DENIED"
            elif case == "expired_approval":
                with sqlite3.connect(database) as db:
                    db.execute("UPDATE exact_approvals SET expires_at='2000-01-01T00:00:00Z'")
                with pytest.raises(Exception) as error:
                    session.core.host_decide_approval(approval.request_id, decision="allow")
                observed["refusal"] = str(error.value)
                assert "APPROVAL_EXPIRED" in str(error.value)
                with pytest.raises(CoreV05Refused, match="^RESERVATION_NOT_DISPATCHABLE$"):
                    dispatcher.run("negative")
                observed["dispatch_refusal"] = "RESERVATION_NOT_DISPATCHABLE"
                observed["repeated"] = dispatcher.run("negative")
                assert observed["repeated"]["state"] == "OUTCOME_UNKNOWN"
            elif case == "invalid_owner":
                with sqlite3.connect(database) as db:
                    db.execute("UPDATE owners SET epoch=epoch+1")
                with pytest.raises(Exception) as error:
                    dispatcher.run("negative")
                observed["refusal"] = str(error.value)
                assert str(error.value) == "STALE_EPOCH"
            elif case == "pause_at_factory":
                from zonghe_runtime.runtime.inbox import InboxKind
                inbox = session.attach_inbox()
                session.core.host_decide_approval(approval.request_id, decision="allow")
                adapter = session.broker.adapters["run_tests"]
                original_arguments = adapter._arguments
                def arguments_then_actual_pause(invocation):
                    arguments = original_arguments(invocation)
                    receipt, refusal = inbox.submit(request_id="pause-before-factory", kind=InboxKind.CONTROL,
                        content="pause", payload=dict(verb="pause"))
                    assert receipt is not None and refusal is None
                    return arguments
                adapter._arguments = arguments_then_actual_pause
                observed["result"] = dispatcher.run("negative")
                assert observed["result"]["state"] == "OUTCOME_UNKNOWN"
                assert session.execution_control == "pause"
                assert session.core.list_approvals()[0].status == "CONSUMED"
            else:
                session.core.host_decide_approval(approval.request_id, decision="allow")
                checked = dispatcher.run("negative")
                observed["checked"] = checked
                assert checked["state"] == "EVIDENCE_RECORDED" and checked["checks"][0]["satisfied"]
                if case == "stale_evidence":
                    # External writer changes an admitted input after the real check.
                    (workspace / "src/app.py").write_text("value = 2\n", encoding="utf-8")
                repeated = dispatcher.run("negative")
                observed["repeated"] = repeated
                assert (workspace / "count.txt").read_text() == "1"
                assert repeated["checks"][0]["evidence_id"] == checked["checks"][0]["evidence_id"]
                if case == "stale_evidence":
                    acceptance = repeated.get("acceptance")
                    assert acceptance is None or acceptance["verdict"] != "PASS"
                    if acceptance:
                        assert "check:CHECK-1" in acceptance["residual_deficit"], acceptance
                with sqlite3.connect(database) as db:
                    assert db.execute("SELECT count(*) FROM native_checks").fetchone()[0] == 1
        if case not in {"stale_evidence", "duplicate"}:
            assert not (workspace / "count.txt").exists()
        with sqlite3.connect(tmp_path / "core/authority-v05.sqlite3") as db:
            observed["started_reservations"] = db.execute("SELECT count(*) FROM reservations WHERE started=1").fetchone()[0]
            observed["checked_evidence"] = db.execute("SELECT count(*) FROM native_checks").fetchone()[0]
        if case == "pause_at_factory":
            assert observed["started_reservations"] == 1 and observed["checked_evidence"] == 0
        elif case not in {"stale_evidence", "duplicate"}:
            assert observed["started_reservations"] == observed["checked_evidence"] == 0
    finally:
        session.close()
        root = os.environ.get("ALPHA02_NEGATIVE_EVIDENCE_DIR")
        if root:
            target = Path(root) / case
            target.mkdir(parents=True, exist_ok=False)
            (target / "facts.json").write_text(json.dumps(observed, indent=2), encoding="utf-8")
            shutil.copytree(tmp_path, target / "bundle", ignore=shutil.ignore_patterns("*.lock"))


def test_actual_timeout_retains_observed_effect_and_unknown_budget_without_replay(tmp_path):
    session, workspace = new_session(tmp_path, timeout_case=True)
    observed = {}
    try:
        dispatcher = NativeVerificationDispatcher(session)
        first = dispatcher.run("actual-timeout")
        assert first["state"] == "WAITING_FOR_APPROVAL"
        approval = session.core.list_approvals()[0]
        assert approval.actual_args["timeout_s"] == 5
        session.core.host_decide_approval(approval.request_id, decision="allow")
        result = dispatcher.run("actual-timeout")
        observed["result"] = result
        assert result["state"] == "OUTCOME_UNKNOWN", result
        assert (workspace / "count.txt").read_text() == "1"  # real pre-timeout side effect
        assert result["checks"][0]["process"]["status"] == "OUTCOME_UNKNOWN"
        assert dispatcher.run("actual-timeout")["state"] == "OUTCOME_UNKNOWN"
        assert (workspace / "count.txt").read_text() == "1"
        with sqlite3.connect(tmp_path / "core/authority-v05.sqlite3") as db:
            row = db.execute("SELECT started,settlement FROM reservations WHERE reservation_id=?", (approval.reservation_id,)).fetchone()
            observed["reservation"] = row
            assert row[0] == 1 and json.loads(row[1])["outcome_certainty"] == "unknown"
        assert "acceptance" not in result
    finally:
        session.close()
        root = os.environ.get("ALPHA02_NEGATIVE_EVIDENCE_DIR")
        if root:
            target = Path(root) / "actual_timeout"
            target.mkdir(parents=True, exist_ok=False)
            (target / "facts.json").write_text(json.dumps(observed, indent=2), encoding="utf-8")
            shutil.copytree(tmp_path, target / "bundle", ignore=shutil.ignore_patterns("*.lock"))

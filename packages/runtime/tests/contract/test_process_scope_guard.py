"""PROCESS-SCOPE-01: a Runtime veto is never an OS isolation or a Core grant."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from unittest.mock import patch

import pytest

from zonghe_runtime.desktop.task_drafts import build_task_draft, draft_digest
from zonghe_runtime.runtime.action import ActionProposal
from zonghe_runtime.runtime.native_commands import NativeCommandConfig
from zonghe_runtime.runtime.native_verification import NativeVerificationDispatcher
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
from zonghe_runtime.runtime.session import RuntimeSession
from zonghe_runtime.runtime.tool_args import ToolCallArgs


RUNTIME = Path(__file__).resolve().parents[2]
CORE = RUNTIME.parent / "core"
REFUSAL = "RUNTIME_PROCESS_SCOPE_UNPROVEN"


def real_session(root, *, protected=True, check_body=None):
    workspace = root / "workspace"
    (workspace / "src").mkdir(parents=True)
    (workspace / "tests").mkdir()
    (workspace / "src/app.py").write_text("value = 1\n", encoding="utf-8")
    (workspace / "tests/test_app.py").write_text("def test_app():\n    assert True\n", encoding="utf-8")
    (workspace / "tests/nested").mkdir()
    (workspace / "tests/empty").mkdir()
    (workspace / "tests/nested/test_child.py").write_text("def test_child():\n    assert True\n", encoding="utf-8")
    (workspace / "check.py").write_text(check_body or "print('actual check')\n", encoding="utf-8")
    prompt = ('修改 src/app.py。\n文件范围：["src/app.py"]\n'
              '验收命令：["python","-B","check.py"]\n预期退出码：0')
    if protected:
        prompt = "先阅读 tests/test_app.py，不得修改测试。\n" + prompt
    draft = build_task_draft(task_id="process-scope", workspace=workspace, prompt=prompt).draft
    confirmation = dict(confirmation_id="fixture-confirmation", draft_digest=draft_digest(draft),
                        confirmed_by="disposable-test-operator", confirmed_by_user=True)
    artifacts = root / "runtime/artifacts"
    artifacts.mkdir(parents=True)
    environment = {key: os.environ[key] for key in ("SystemRoot", "WINDIR", "TEMP", "TMP") if key in os.environ}
    environment["PYTHONPATH"] = str(CORE / "src")
    identity = json.loads(subprocess.check_output([sys.executable, "-B", "-m", "veritas.zr_abi_v05",
        "--workspace-identity", str(workspace)], env=environment))
    # Core command admission requires an actual executable rather than a venv symlink.
    executable = str(Path(sys.executable).resolve())
    command_config = NativeCommandConfig(executables=(("python", executable),), max_timeout_s=30)
    host = dict(task_id="process-scope", workspace_id=identity["workspace_id"], draft=draft,
        confirmation=confirmation, workspace_registry_path=str(root / "registry.sqlite3"),
        entry_qualification="offline_disposable_v05", runtime_source_root=None,
        holder="process-scope-fixture", lease_expires_at="2999-01-01T00:00:00Z",
        budget=dict(requests=20, tool_calls=20, tokens=100000, output_bytes=1000000, wall_seconds=1000),
        capabilities=["read", "write", "command"], artifact_root=str(artifacts),
        # The real Desktop backend passes the same map into Core admission; without it Core
        # refuses the executable before it can reach the process-start boundary.
        command_executables=dict(command_config.executables),
        tool_effects={"run_tests": "NON_IDEMPOTENT_COMMAND", "run_command": "NON_IDEMPOTENT_COMMAND",
                      "apply_patch": "RECONCILABLE_WRITE", "read_file": "PURE_READ"})
    host_path = root / "host.json"
    host_path.write_text(json.dumps(host), encoding="utf-8")
    profile = root / "permissions.json"
    profile.write_text(json.dumps(dict(policy_version="v2", rules=[dict(
        capabilities=["read", "write", "command"], authorization="allow")])), encoding="utf-8")
    session = RuntimeSession(core_root=CORE, runtime_root=RUNTIME, workspace=workspace,
        meta_root=root / "core", run_home=root / "runtime", native_host_config=host_path,
        permission_profile=profile, use_workspace_catalogue=True,
        native_command_config=command_config,
        tool_call_bounds=ResourceBounds(requests=0, tool_calls=1, tokens=0, output_bytes=65536, wall_seconds=30))
    session.open(spec_ref="process-scope", idempotency_key="native")
    return session, workspace


def dispatch(session, tool, args, identifier="scope-attempt"):
    call = ToolCallArgs(args=args)
    return session.broker.dispatch(proposal=ActionProposal(tool_id=tool, args_digest=call.digest, call=call),
        attempt_id=identifier, invocation_id=identifier, authority_epoch=session.authority_epoch,
        log=session.log, wall_time=time.time())


@pytest.mark.parametrize("tool,args", [
    ("run_command", dict(argv=["python", "-c", "from pathlib import Path;Path('tests/test_app.py').write_text('bad')"])),
    ("run_command", dict(argv=["python", "-c", "print('innocent argv cannot prove write targets')"])),
    ("run_tests", dict(commands=[["python", "-B", "check.py"]])),
])
def test_protected_process_refusal_precedes_budget_exact_and_os_start(tmp_path, tool, args):
    session, workspace = real_session(tmp_path)
    try:
        before = (workspace / "tests/test_app.py").read_bytes()
        with patch.object(session.core, "prepare_tool_budget", side_effect=AssertionError("no budget")), \
             patch.object(session.broker.adapters[tool], "invoke", side_effect=AssertionError("no dispatch")):
            result = dispatch(session, tool, args)
        assert result.refused_before_start and not result.started
        assert result.refusal_reason == REFUSAL
        assert result.attempt.authorization is None
        assert not session.core.list_approvals()
        assert session.core.budget_view()["occupied"]["tool_calls"] == 0
        assert (workspace / "tests/test_app.py").read_bytes() == before
    finally:
        session.close()


def test_unavailable_scope_fails_closed_before_budget(tmp_path):
    session, _ = real_session(tmp_path, protected=False)
    try:
        with patch.object(session, "_current_native_path_policy", side_effect=RuntimeError("projection unavailable")), \
             patch.object(session.core, "prepare_tool_budget", side_effect=AssertionError("no budget")):
            result = dispatch(session, "run_command", dict(argv=["python", "-c", "print(1)"]))
        assert result.refused_before_start
        assert result.refusal_reason == "RUNTIME_PROCESS_SCOPE_UNAVAILABLE"
    finally:
        session.close()


def test_source_edit_is_still_core_authorized_and_real(tmp_path):
    session, workspace = real_session(tmp_path)
    try:
        protected = (workspace / "tests/test_app.py").read_bytes()
        result = dispatch(session, "apply_patch", dict(op="replace", path="src/app.py", content="value = 2\n"))
        assert result.started and not result.refused_before_start
        assert (workspace / "src/app.py").read_bytes() == b"value = 2\n"
        assert (workspace / "tests/test_app.py").read_bytes() == protected
    finally:
        session.close()


def test_declared_check_runs_without_protection_and_retains_measured_usage(tmp_path):
    session, _ = real_session(tmp_path, protected=False)
    try:
        dispatcher = NativeVerificationDispatcher(session)
        first = dispatcher.run("actual-check")
        assert first["state"] == "WAITING_FOR_APPROVAL", first
        approval = session.core.list_approvals()[0]
        session.core.host_decide_approval(approval.request_id, decision="allow")
        result = dispatcher.run("actual-check")
        assert result["state"] == "EVIDENCE_RECORDED", result
        assert result["checks"][0]["exit_code"] == 0
        assert session.core.budget_view()["occupied"]["tool_calls"] == 1
    finally:
        session.close()


def test_declared_check_records_runtime_refusal_even_with_existing_exact(tmp_path):
    session, _ = real_session(tmp_path)
    try:
        dispatcher = NativeVerificationDispatcher(session)
        # Seed a historical pending ticket through the pre-guard path. No process starts.
        previous = getattr(session.broker, "pre_dispatch_guard", None)
        session.broker.pre_dispatch_guard = None
        first = dispatcher.run("guarded-check")
        session.broker.pre_dispatch_guard = previous
        assert first["state"] == "WAITING_FOR_APPROVAL", first
        ticket = session.core.list_approvals()[0]
        session.core.host_decide_approval(ticket.request_id, decision="allow")
        result = dispatcher.run("guarded-check")
        assert result["state"] == "REFUSED", result
        assert result["checks"][0]["reason"] == REFUSAL
        assert session.broker.adapters["run_tests"].last_capture is None
        assert session.core.list_approvals()[0].status == "ALLOWED", "no consume or fake release"
    finally:
        session.close()

"""Core creates demands; the real Runtime Broker owns process dispatch."""
import json
from pathlib import Path
import subprocess
import sys
import os

import pytest

from zonghe_runtime.desktop.task_drafts import build_task_draft
from zonghe_runtime.runtime.native_commands import NativeCommandConfig
from zonghe_runtime.runtime.native_verification import NativeVerificationDispatcher
from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
from zonghe_runtime.runtime.session import RuntimeSession

RUNTIME = Path(__file__).resolve().parents[2]
CORE = RUNTIME.parent / "core"


def preserve(label, result, session):
    selected = os.environ.get("UPG3_VERIFICATION_EVIDENCE_DIR")
    if not selected:
        return
    root = Path(selected) / label
    root.mkdir(parents=True, exist_ok=True)
    (root / "receipt.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    from zonghe_runtime.runtime.raw_artifacts import TypedRawArtifactStorage
    store = TypedRawArtifactStorage(root=Path(session.run_home) / "artifacts" / "raw")
    for number, pointer in enumerate(store.catalogue()):
        (root / (str(number) + "-" + pointer.stream + ".bin")).write_bytes(store.read_bytes(pointer.artifact_id))


def real_session(tmp_path, *, expected=1, actual=1, authorization="allow"):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "check.py").write_text("import pathlib,sys\np=pathlib.Path('count.txt')\np.write_text(str(int(p.read_text())+1) if p.exists() else '1')\nprint('original check output')\nsys.exit(" + str(actual) + ")", encoding="utf-8")
    prompt = '验收命令：["python","-I","check.py"]\n预期退出码：' + str(expected)
    draft = build_task_draft(task_id="verification-task", workspace=workspace, prompt=prompt).draft
    artifacts = tmp_path / "runtime" / "artifacts"
    artifacts.mkdir(parents=True)
    env = dict(os.environ, PYTHONPATH=str(CORE / "src"))
    identity = json.loads(subprocess.check_output([sys.executable, "-B", "-m", "veritas.zr_abi_v05", "--workspace-identity", str(workspace)], env=env))
    executable = str(Path(sys.executable).resolve())
    host = dict(task_id="verification-task", workspace_id=identity["workspace_id"], draft=draft,
        workspace_registry_path=str(tmp_path / "registry.sqlite3"), entry_qualification="offline_disposable_v05",
        runtime_source_root=None, holder="verification-fixture", lease_expires_at="2999-01-01T00:00:00Z",
        budget=dict(requests=20, tool_calls=20, tokens=100000, output_bytes=1000000, wall_seconds=1000),
        capabilities=["read", "command"], tool_effects={"run_tests": "NON_IDEMPOTENT_COMMAND"}, artifact_root=str(artifacts),
        # Host-declared trusted executable registry: Core refuses unregistered executables
        # (EXECUTABLE_NOT_REGISTERED, default-empty = default-deny). The production desktop
        # host writes the same field into host config (backend.py:2580), mirroring the
        # in-process NativeCommandConfig mapping below. A19a Plan A fixture fix (r119 DIAGNOSIS §2.3/§7.1).
        command_executables={"python": executable})
    host_path = tmp_path / "host.json"
    host_path.write_text(json.dumps(host), encoding="utf-8")
    profile = tmp_path / "permission.json"
    profile.write_text(json.dumps(dict(policy_version="v2", rules=[dict(capabilities=["command"], authorization=authorization), dict(capabilities=["read"], authorization="allow")])), encoding="utf-8")
    session = RuntimeSession(core_root=CORE, runtime_root=RUNTIME, workspace=workspace, meta_root=tmp_path / "core",
        run_home=tmp_path / "runtime", native_host_config=host_path, permission_profile=profile, use_workspace_catalogue=True,
        native_command_config=NativeCommandConfig(executables=(("python", executable),), max_timeout_s=30),
        tool_call_bounds=ResourceBounds(requests=0, tool_calls=1, tokens=0, output_bytes=65536, wall_seconds=30))
    session.open(spec_ref="verification-task", idempotency_key="native")
    return session, workspace


@pytest.mark.parametrize("actual,satisfied", [(1, True), (0, False)])
def test_real_expected_one_preserves_actual_exit_and_core_decides(tmp_path, actual, satisfied):
    # A19a Plan A oracle rewrite (r119 DIAGNOSIS §3/§7.2 方案 A): since Core checkpoint 6612db7
    # an owned demand-bound check hits the risk gate (requires_exact_approval) even under an
    # allow profile, so the old oracle's premise "allow 免审" no longer holds. The epilogue is
    # now isomorphic to test_waiting_approval_*: dock WAITING_FOR_APPROVAL (no start), decide
    # through the formal approval channel, resume the SAME invocation, and then assert the
    # original core-decides semantics unchanged on its evidence. 原断言 protecting X →
    # 新断言 protecting X + 审批通路, assertion by assertion below.
    session, workspace = real_session(tmp_path, actual=actual)
    try:
        dispatcher = NativeVerificationDispatcher(session)
        # 新增（与 #3 同构）：protecting no-start —— 审批前命令不得启动（零执行、零写入）。
        before = dispatcher.run("check-request")
        assert before["state"] == "WAITING_FOR_APPROVAL", before
        assert not (workspace / "count.txt").exists()
        # 新增（与 #3 同构）：protecting Exact 票面绑定 —— 待批的正是原 demand 的确切 argv。
        approval = session.core.list_approvals()[0]
        assert approval.actual_args["commands"] == [["python", "-I", "check.py"]]
        # 新增（与 #3 同构）：正式通路批准 —— 与 test_waiting_approval_* 的 host_decide_approval 相同机制。
        session.core.host_decide_approval(approval.request_id, decision="allow")
        # 原断言 protecting "state == EVIDENCE_RECORDED"（命令真实运行且证据落账）→ 新断言
        # protecting 同一语义 + 审批通路（证据在正式批准并恢复同一 invocation 之后落账）。
        result = dispatcher.run("check-request")
        assert result["state"] == "EVIDENCE_RECORDED", result
        check = result["checks"][0]
        # 新增（与 #3 同构）：protecting 同 invocation 恢复 —— resume 不换 invocation。
        assert check["invocation_id"] == approval.invocation_id
        # 原断言 protecting actual_exit preservation + Core-decides（exit_code 是命令真实退出码，
        # satisfied 由 Core 对比 expected_exit 决定）→ 逐字保留，语义不变。
        assert check["exit_code"] == actual and check["satisfied"] is satisfied
        # 原断言 protecting 命令自身成败的客观记录 → 逐字保留，语义不变。
        assert check["status"] == ("FAILED" if actual else "SUCCEEDED")
        # 原断言 protecting Core-decides 验收裁决（PASS / MORE_EVIDENCE_REQUIRED 由 Core 机械对比给出）→ 逐字保留。
        assert result["acceptance"]["verdict"] == ("PASS" if satisfied else "MORE_EVIDENCE_REQUIRED")
        # 原断言 protecting 机械核验渠道 → 逐字保留。
        assert result["acceptance"]["acceptance_kind"] == "MECHANICAL_CHECKED"
        # 原断言 protecting EVIDENCE_RECORDED 幂等、不重放命令 → 逐字保留。
        assert dispatcher.run("check-request") == result
        # 原断言 protecting 命令恰好执行一次 → 逐字保留（审批前零执行已由上方 not exists 强化）。
        assert (workspace / "count.txt").read_text() == "1"
        # 原断言 protecting 预算恰好占用一次 → 逐字保留。
        assert session.core.budget_view()["occupied"]["tool_calls"] == 1
        # 新增（与 #3 同构）：protecting 审批闭环 —— 票恰好消费一次（PENDING → CONSUMED）。
        assert session.core.list_approvals()[0].status == "CONSUMED"
        preserve("actual-" + str(actual), result, session)
    finally:
        session.close()


def test_waiting_approval_does_not_start_then_resumes_original_invocation(tmp_path):
    session, workspace = real_session(tmp_path, authorization="prompt")
    try:
        dispatcher = NativeVerificationDispatcher(session)
        before = dispatcher.run("check-request")
        assert before["state"] == "WAITING_FOR_APPROVAL", before
        assert not (workspace / "count.txt").exists()
        approval = session.core.list_approvals()[0]
        assert approval.actual_args["commands"] == [["python", "-I", "check.py"]]
        session.core.host_decide_approval(approval.request_id, decision="allow")
        after = dispatcher.run("check-request")
        assert after["state"] == "EVIDENCE_RECORDED", after
        assert after["checks"][0]["invocation_id"] == approval.invocation_id
        assert (workspace / "count.txt").read_text() == "1"
        assert session.core.list_approvals()[0].status == "CONSUMED"
        preserve("exact-approval", after, session)
    finally:
        session.close()


def test_ambiguous_dispatch_checkpoint_never_replays_command(tmp_path):
    session, workspace = real_session(tmp_path)
    try:
        dispatcher = NativeVerificationDispatcher(session)
        state = dispatcher.prepare("check-request")
        state["checks"][0]["state"] = "DISPATCHING"
        dispatcher.persist("check-request", state)
        result = dispatcher.run("check-request")
        assert result["state"] == "OUTCOME_UNKNOWN"
        assert not (workspace / "count.txt").exists()
        preserve("unknown-no-replay", result, session)
    finally:
        session.close()

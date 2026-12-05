"""CONFIRMATION-TRUST-01: the presented draft is what the digest binds.

The checks here use the real DesktopService -> Runtime backend -> Core admission
path. The provider endpoint is intentionally unreachable; nothing in this module
claims a model result or a Core PASS.
"""
import json

import pytest

from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from zonghe_runtime.desktop.task_drafts import build_task_draft, draft_digest
from test_upg6_native_config import config_value, save_config
from test_upg6_native_backend import wait_snapshot


def make_backend(tmp_path, workspace):
    return load_native_backend(save_config(tmp_path, config_value(workspace, "http://127.0.0.1:9/v1")), tmp_path / "native")


def workspace_with_read_scope(tmp_path):
    workspace = tmp_path / "workspace"
    (workspace / "tests").mkdir(parents=True)
    (workspace / "answer.txt").write_text("OLD\n", encoding="utf-8")
    (workspace / "checks.py").write_text("raise SystemExit(0)\n", encoding="utf-8")
    (workspace / "tests" / "test_answer.py").write_text("def test_answer():\n    assert True\n", encoding="utf-8")
    return workspace


def prompt_with_assertion():
    assertion = {"assertion_id": "IA-1", "criterion_ids": ["CHECK-1"],
                 "kind": "forbidden_text", "params": {"path": "answer.txt", "pattern": "OLD"},
                 "description": "the OLD marker is gone"}
    return ('修改 `answer.txt`。\n先只读查看 tests。\n'
            '文件范围：["answer.txt"]\n'
            '验收命令：["python","-I","checks.py"]\n预期退出码：0\n'
            '内容断言：' + json.dumps([assertion]))


def start_and_wait(service, workspace, prompt):
    assert service.handle(dict(requestId="start", method="workbench.start",
        payload=dict(workspacePath=str(workspace), prompt=prompt)))["ok"]
    return wait_snapshot(service, lambda s: bool(s.get("pendingDraft")))


def test_presentation_exposes_goal_criteria_assertions_permissions_and_real_provenance(tmp_path):
    workspace = workspace_with_read_scope(tmp_path)
    result = build_task_draft(task_id="trust-01", workspace=workspace,
                              prompt=prompt_with_assertion(), core_content_assertions=True)
    draft = result.presentation()

    assert draft["confirmationRequired"] is True
    assert draft["userIntent"] == prompt_with_assertion()
    assert draft["schemaVersion"] == 5
    assert [row["check_id"] for row in draft["checks"]] == ["CHECK-1"]
    assert draft["assertions"][0]["assertion_id"] == "IA-1"
    assert draft["writePaths"] == ["answer.txt"]
    assert draft["readOnlyPaths"] == ["tests"]
    assert draft["mustNotModify"] == ["tests"]

    provenance = draft["provenance"]
    assert provenance["intent"]["origin"] == "user"
    assert provenance["intent"]["sourceText"] == prompt_with_assertion()
    assert provenance["criteria"][0]["criterionId"] == "CHECK-1"
    assert provenance["criteria"][0]["origin"] == "trusted_template"
    assert provenance["checks"][0]["checkId"] == "CHECK-1"
    assert provenance["checks"][0]["origin"] == "trusted_template"
    assert provenance["writePaths"] == [{"path": "answer.txt", "origin": "user",
                                         "sourceText": "[\"answer.txt\"]"}]
    assert provenance["readOnlyPaths"][0]["path"] == "tests"
    assert provenance["readOnlyPaths"][0]["origin"] == "trusted_template"
    assert provenance["mustNotModify"][0]["origin"] == "trusted_template"
    assert provenance["assertions"][0]["assertionId"] == "IA-1"
    assert provenance["assertions"][0]["origin"] == "user"
    assert "IA-1" in provenance["assertions"][0]["sourceText"]

    # The projection is display-only: the confirmation digest is over the draft,
    # not over the presentation's added keys.
    assert draft["digest"] == draft_digest(result.draft) == result.digest


def test_accept_records_the_exact_digest_before_core_admission(tmp_path):
    workspace = workspace_with_read_scope(tmp_path)
    backend = make_backend(tmp_path, workspace)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        snapshot = start_and_wait(service, workspace, prompt_with_assertion())
        draft = snapshot["pendingDraft"]
        assert snapshot["header"]["runId"] is None
        assert backend._facade is None

        reply = service.handle(dict(requestId="accept-exact", method="workbench.confirmDraft",
            payload=dict(draftId=draft["draftId"], digest=draft["digest"],
                displayBinding=draft["confirmationBinding"], decision="accept")))
        assert reply["ok"] and reply["result"]["applied"] is False

        record = service.backend._tasks[draft["draftId"]]
        confirmation = record["host"]["confirmation"]
        assert confirmation["confirmation_id"] == "accept-exact"
        assert confirmation["draft_digest"] == draft["digest"]
        assert confirmation["confirmed_by_user"] is True
        assert record["state"] != "WAITING_DRAFT"
        after = service.handle(dict(requestId="snapshot", method="workbench.snapshot", payload={}))["result"]
        assert after["pendingDraft"] is None
        assert after["header"]["verdict"] in (None, "UNKNOWN")
        assert after["header"]["verdict"] != "PASS"


def test_reject_clears_the_draft_without_admission(tmp_path):
    workspace = workspace_with_read_scope(tmp_path)
    backend = make_backend(tmp_path, workspace)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        snapshot = start_and_wait(service, workspace, prompt_with_assertion())
        draft = snapshot["pendingDraft"]
        reply = service.handle(dict(requestId="reject-exact", method="workbench.confirmDraft",
            payload=dict(draftId=draft["draftId"], digest=draft["digest"], decision="reject")))
        assert reply["ok"] and reply["result"]["applied"] is False
        record = service.backend._tasks[draft["draftId"]]
        assert record["state"] == "DRAFT_REJECTED"
        assert "confirmation" not in record["host"]
        assert backend._facade is None
        after = service.handle(dict(requestId="snapshot", method="workbench.snapshot", payload={}))["result"]
        assert after["pendingDraft"] is None
        assert after["header"]["execution"] == "CANCELLED"


def test_content_permission_and_verification_changes_invalidate_old_digest(tmp_path):
    workspace = workspace_with_read_scope(tmp_path)
    backend = make_backend(tmp_path, workspace)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        snapshot = start_and_wait(service, workspace, prompt_with_assertion())
        draft = snapshot["pendingDraft"]
        record = service.backend._tasks[draft["draftId"]]

        # 1. 验收标准内容变化。
        record["host"]["draft"]["success_conditions"][0]["value"]["description"] = "changed criterion"
        reply = service.handle(dict(requestId="stale-content", method="workbench.confirmDraft",
            payload=dict(draftId=draft["draftId"], digest=draft["digest"],
                displayBinding=draft["confirmationBinding"], decision="accept")))
        assert reply["error"]["code"] == "DRAFT_CONFIRMATION_STALE"

        # 2. 验证命令条件变化。
        record["host"]["draft"]["verification_plan"][0]["value"]["expected_exit"] = 1
        reply = service.handle(dict(requestId="stale-check", method="workbench.confirmDraft",
            payload=dict(draftId=draft["draftId"], digest=draft["digest"],
                displayBinding=draft["confirmationBinding"], decision="accept")))
        assert reply["error"]["code"] == "DRAFT_CONFIRMATION_STALE"

        # 3. 权限范围变化：新增可写路径与受保护路径。
        record["host"]["draft"]["allowed_paths"].append(
            {"value": "extra.py", "origin": "user", "source_text": "changed scope"})
        record["host"]["draft"]["must_not_modify"].append(
            {"value": "checks.py", "origin": "trusted_template", "source_text": "changed protection"})
        reply = service.handle(dict(requestId="stale-scope", method="workbench.confirmDraft",
            payload=dict(draftId=draft["draftId"], digest=draft["digest"],
                displayBinding=draft["confirmationBinding"], decision="accept")))
        assert reply["error"]["code"] == "DRAFT_CONFIRMATION_STALE"

        after = service.handle(dict(requestId="snapshot", method="workbench.snapshot", payload={}))["result"]
        assert after["pendingDraft"] is not None
        assert after["pendingDraft"]["digest"] == draft["digest"], "the stale draft stays visible and bound to its own digest"
        assert record["state"] == "WAITING_DRAFT"
        assert backend._facade is None


def test_no_content_assertion_keeps_the_key_and_exposes_scope(tmp_path):
    workspace = workspace_with_read_scope(tmp_path)
    prompt = ('修改 `answer.txt`。\n先只读查看 tests。\n'
              '文件范围：["answer.txt"]\n验收命令：["python","-I","checks.py"]\n预期退出码：0')
    result = build_task_draft(task_id="no-assertion", workspace=workspace, prompt=prompt)
    draft = result.presentation()
    assert draft["schemaVersion"] == 5
    assert draft["assertions"] == []
    assert draft["provenance"]["assertions"] == []
    assert draft["mustNotModify"] == ["tests"]
    assert draft["confirmationRequired"] is True

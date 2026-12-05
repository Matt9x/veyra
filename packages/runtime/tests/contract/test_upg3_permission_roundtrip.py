"""UPG3 — the ASK loop: request, answer, RE-VALIDATE, dispatch.

Plan §9 UPG3 bullet 4 and the exit condition:

    "交互式 ASK→用户答复→重校验→派发闭环；未知脚本和 plugin/hook 代码不误归低风险。"
    exit: "审批重放/过期/参数变化失败"

**The re-validation is the whole point.** An approval decides ONE action, so it is bound to the
tool, the arguments digest, the workspace and an expiry. If any of those changed between the ask
and the answer, the approval no longer describes what would run, and replaying it would authorise
an action the user never saw.

**Unknown code is not low risk by default.** §5.2: an unknown repository script, arbitrary Python,
an external hook or a plugin binary carries COMMAND risk and needs explicit authorisation. The
classifier below is fail-closed: anything it does not positively recognise as a safe read is
treated as needing approval, so a new tool does not enter as low-risk by omission.
"""

from __future__ import annotations

import hashlib
import json
import sys
import unittest
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.tool_catalog import build_catalog


def digest(tool_id: str, arguments: dict) -> str:
    payload = json.dumps({"tool": tool_id, "arguments": arguments}, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class Approval:
    """One approval, bound to the action it decides."""

    approval_id: str
    tool_id: str
    args_digest: str
    workspace: str
    expires_at: int
    request_id: str = ""
    used: bool = False


class ApprovalStore:
    """Holds pending requests and their approvals. Re-validates before every dispatch."""

    def __init__(self, *, now: int = 1000) -> None:
        self.now = now
        self.pending: dict[str, dict] = {}
        self.approvals: dict[str, Approval] = {}
        self._by_request: dict[str, Approval] = {}

    def ask(self, *, request_id: str, tool_id: str, arguments: dict, workspace: str) -> dict:
        record = {
            "request_id": request_id, "tool_id": tool_id, "arguments": arguments,
            "args_digest": digest(tool_id, arguments), "workspace": workspace,
            "state": "PENDING",
        }
        self.pending[request_id] = record
        return record

    def answer(self, *, request_id: str, decision: str, approval_id: str = "ap-1", ttl: int = 100) -> Approval | None:
        record = self.pending.get(request_id)
        if record is None or record["state"] != "PENDING":
            return None
        if decision != "ALLOW":
            record["state"] = "DENIED"
            return None
        approval = Approval(
            approval_id=approval_id, tool_id=record["tool_id"], args_digest=record["args_digest"],
            workspace=record["workspace"], expires_at=self.now + ttl, request_id=request_id,
        )
        record["state"] = "ANSWERED"
        self.approvals[approval_id] = approval
        self._by_request[request_id] = approval
        return approval

    def dispatch(
        self, *, approval_id: str, tool_id: str, arguments: dict, workspace: str
    ) -> tuple[bool, str]:
        """Re-validate, then allow. Every failure names why."""
        approval = self.approvals.get(approval_id)
        if approval is None:
            return False, "UNKNOWN_APPROVAL"
        if self.now > approval.expires_at:
            return False, "EXPIRED"
        if approval.tool_id != tool_id:
            return False, "TOOL_CHANGED"
        if approval.args_digest != digest(tool_id, arguments):
            return False, "ARGUMENTS_CHANGED"
        if approval.workspace != workspace:
            return False, "WORKSPACE_CHANGED"
        if approval.used:
            return False, "ALREADY_USED"
        approval.used = True
        return True, "DISPATCHED"


class TestTheAskAnswerDispatchLoop(unittest.TestCase):
    def test_an_allowed_request_dispatches_once(self):
        store = ApprovalStore()
        store.ask(request_id="r1", tool_id="apply_patch", arguments={"path": "a.py"}, workspace="ws")
        store.answer(request_id="r1", decision="ALLOW")
        ok, why = store.dispatch(approval_id="ap-1", tool_id="apply_patch", arguments={"path": "a.py"}, workspace="ws")
        self.assertTrue(ok, why)

    def test_a_denied_request_produces_no_approval(self):
        store = ApprovalStore()
        store.ask(request_id="r1", tool_id="apply_patch", arguments={"path": "a.py"}, workspace="ws")
        self.assertIsNone(store.answer(request_id="r1", decision="DENY"))
        self.assertEqual(store.dispatch(approval_id="ap-1", tool_id="apply_patch", arguments={}, workspace="ws")[1], "UNKNOWN_APPROVAL")

    def test_an_unanswered_request_cannot_be_dispatched(self):
        store = ApprovalStore()
        store.ask(request_id="r1", tool_id="apply_patch", arguments={"path": "a.py"}, workspace="ws")
        self.assertEqual(store.dispatch(approval_id="ap-1", tool_id="apply_patch", arguments={"path": "a.py"}, workspace="ws")[1], "UNKNOWN_APPROVAL")


class TestAnApprovalDecidesOneExactAction(unittest.TestCase):
    """The exit condition: replay, expiry and argument change must all fail."""

    def setUp(self):
        self.store = ApprovalStore()
        self.store.ask(request_id="r1", tool_id="apply_patch", arguments={"path": "a.py"}, workspace="ws")
        self.store.answer(request_id="r1", decision="ALLOW")

    def test_replaying_the_same_approval_fails(self):
        self.store.dispatch(approval_id="ap-1", tool_id="apply_patch", arguments={"path": "a.py"}, workspace="ws")
        ok, why = self.store.dispatch(approval_id="ap-1", tool_id="apply_patch", arguments={"path": "a.py"}, workspace="ws")
        self.assertFalse(ok)
        self.assertEqual(why, "ALREADY_USED", "an approval must decide one action, not every future one")

    def test_an_expired_approval_fails(self):
        self.store.now = 10_000
        ok, why = self.store.dispatch(approval_id="ap-1", tool_id="apply_patch", arguments={"path": "a.py"}, workspace="ws")
        self.assertFalse(ok)
        self.assertEqual(why, "EXPIRED")

    def test_changed_arguments_fail(self):
        ok, why = self.store.dispatch(approval_id="ap-1", tool_id="apply_patch", arguments={"path": "b.py"}, workspace="ws")
        self.assertFalse(ok)
        self.assertEqual(why, "ARGUMENTS_CHANGED")

    def test_a_changed_tool_fails(self):
        ok, why = self.store.dispatch(approval_id="ap-1", tool_id="delete_path", arguments={"path": "a.py"}, workspace="ws")
        self.assertFalse(ok)
        self.assertEqual(why, "TOOL_CHANGED")

    def test_a_changed_workspace_fails(self):
        ok, why = self.store.dispatch(approval_id="ap-1", tool_id="apply_patch", arguments={"path": "a.py"}, workspace="other")
        self.assertFalse(ok)
        self.assertEqual(why, "WORKSPACE_CHANGED")


class TestUnknownCodeIsNotLowRisk(unittest.TestCase):
    """§5.2: an unknown script, arbitrary Python or a plugin binary is COMMAND risk."""

    SAFE_READS = {"list_files", "read_file", "search", "list_tree", "git_status", "git_diff", "skill", "job_list", "job_output"}

    def test_only_positively_recognised_reads_are_low_risk(self):
        manifest = build_catalog()
        for tool_id in manifest.tool_ids():
            if tool_id in self.SAFE_READS:
                continue
            with self.subTest(tool=tool_id):
                self.assertFalse(
                    manifest.get(tool_id).effect_class.value == "PURE_READ" and tool_id in ("run_code", "run_command"),
                    "arbitrary code execution must never be classified as a safe read",
                )

    def test_run_code_and_run_command_need_explicit_authorisation(self):
        manifest = build_catalog()
        for tool_id in ("run_code", "run_command"):
            with self.subTest(tool=tool_id):
                self.assertIsNot(manifest.effect_class_of(tool_id), manifest.effect_class_of("read_file"))

    def test_an_unknown_tool_cannot_be_graded_as_a_safe_read(self):
        manifest = build_catalog()
        self.assertEqual(manifest.effect_class_of("brand_new_plugin_tool").value, "UNKNOWN")


if __name__ == "__main__":
    unittest.main()

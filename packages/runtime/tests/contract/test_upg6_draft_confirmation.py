from zonghe_runtime.desktop.native_config import load_native_backend
from zonghe_runtime.desktop.service import DesktopService
from test_upg6_native_config import config_value, save_config
from test_upg6_native_backend import wait_snapshot


def make_backend(tmp_path, workspace):
    return load_native_backend(save_config(tmp_path, config_value(workspace, "http://127.0.0.1:9/v1")), tmp_path / "native")


def test_interpreted_draft_waits_before_model_or_core_and_rejects_injection(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    backend = make_backend(tmp_path, workspace)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        prompt = "请修改 `answer.txt`，验收命令：`python -I checks.py`。预期退出码：1。"
        reply = service.handle(dict(requestId="start", method="workbench.start", payload=dict(workspacePath=str(workspace), prompt=prompt)))
        assert reply["ok"]
        snapshot = wait_snapshot(service, lambda s: s["header"]["execution"] == "WAITING_FOR_CONFIRMATION")
        draft = snapshot["pendingDraft"]
        assert snapshot["header"]["runId"] is None
        assert backend._facade is None
        resumed = service.handle(dict(requestId="resume-unconfirmed", method="workbench.control", payload=dict(verb="resume")))
        assert resumed["error"]["code"] == "DRAFT_CONFIRMATION_REQUIRED"
        assert draft["checks"][0]["expected_exit"] == 1
        wrong = service.handle(dict(requestId="wrong", method="workbench.confirmDraft", payload=dict(draftId=draft["draftId"], digest="sha256:" + "0" * 64, displayBinding=draft["confirmationBinding"], decision="accept")))
        assert wrong["error"]["code"] == "DRAFT_CONFIRMATION_STALE"
        # An ACCEPT that does not name the displayed version cannot prove what was seen.
        unbound = service.handle(dict(requestId="unbound", method="workbench.confirmDraft", payload=dict(draftId=draft["draftId"], digest=draft["digest"], decision="accept")))
        assert unbound["error"]["code"] == "DRAFT_DISPLAY_BINDING_REQUIRED"
        injected = service.handle(dict(requestId="injected", method="workbench.confirmDraft", payload=dict(draftId=draft["draftId"], digest=draft["digest"], decision="accept", capabilities=["command"])))
        assert injected["error"]["code"] == "SCHEMA_INVALID"
        denied = service.handle(dict(requestId="reject", method="workbench.confirmDraft", payload=dict(draftId=draft["draftId"], digest=draft["digest"], decision="reject")))
        assert denied["ok"] and denied["result"]["applied"] is False
        after = service.handle(dict(requestId="snapshot", method="workbench.snapshot", payload={}))['result']
        assert after["pendingDraft"] is None and after["header"]["execution"] == "CANCELLED"
        assert backend._facade is None
        resumed = service.handle(dict(requestId="resume-rejected", method="workbench.control", payload=dict(verb="resume")))
        assert resumed["error"]["code"] == "DRAFT_REJECTED"


def test_unconfirmed_draft_survives_restart_without_automatic_admission(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    backend = make_backend(tmp_path, workspace)
    with DesktopService(state_root=tmp_path / "service", backend=backend) as service:
        assert service.handle(dict(requestId="start", method="workbench.start", payload=dict(workspacePath=str(workspace), prompt="修改 `answer.txt`。验收命令：`python -I checks.py`。")))["ok"]
        before = wait_snapshot(service, lambda s: s.get("pendingDraft"))
    with DesktopService(state_root=tmp_path / "service", backend=make_backend(tmp_path, workspace)) as service:
        after = service.handle(dict(requestId="snapshot", method="workbench.snapshot", payload={}))['result']
        assert after["pendingDraft"] == before["pendingDraft"]
        assert after["header"]["execution"] == "WAITING_FOR_CONFIRMATION"
        assert not after["header"]["recoveryRequired"]
        assert service.backend._facade is None

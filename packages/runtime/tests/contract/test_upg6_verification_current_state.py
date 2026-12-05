from types import SimpleNamespace

from zonghe_runtime.desktop.contracts import DesktopRequest
from zonghe_runtime.desktop.native_config import load_native_backend
from test_upg6_native_config import config_value, save_config


def test_unknown_new_check_invalidates_previous_current_pass(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    backend = load_native_backend(save_config(tmp_path, config_value(workspace, "http://127.0.0.1:9/v1")), tmp_path / "native")
    try:
        backend._facade_task = "task"
        backend._tasks["task"] = dict(task_id="task", verification_request_id="check", request_id="original")
        backend._snapshot["header"].update(verdict="PASS", acceptanceKind="MECHANICAL_CHECKED")
        backend._facade = SimpleNamespace(native_verify=lambda _: dict(state="OUTCOME_UNKNOWN", checks=[]))
        backend._publish = lambda *_: None
        backend._verify(DesktopRequest("check", "workbench.verify", {}))
        assert backend._snapshot["header"]["verdict"] == "UNKNOWN"
        assert backend._snapshot["header"].get("acceptanceKind") is None
        assert backend._snapshot["verification"]["state"] == "OUTCOME_UNKNOWN"
    finally:
        backend._facade = None
        backend.close()


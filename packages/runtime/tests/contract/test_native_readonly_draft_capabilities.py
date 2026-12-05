"""A QA draft cannot inherit workspace writes from a broader host configuration."""
from unittest.mock import patch

from zonghe_runtime.desktop.contracts import DesktopRequest
from zonghe_runtime.desktop.native_config import load_native_backend
from test_upg6_native_config import config_value, save_config


def test_no_edit_paths_keep_host_write_capability_out_of_qa_task(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    value = config_value(workspace, "http://127.0.0.1:8099/v1")
    value["capabilities"] = ["read", "write"]
    backend = load_native_backend(save_config(tmp_path, value), tmp_path / "native")
    identity = dict(workspace_id="synthetic", qualified=False, migration_state=None, engine_generation=1)
    try:
        with patch("zonghe_runtime.desktop.workspace_identity.core_workspace_identity", return_value=identity):
            qa = backend._make_start_record(DesktopRequest("qa", "workbench.start",
                dict(workspacePath=str(workspace), prompt="只读地解释工作区，不修改文件。")))
            assert "read" in qa["host"]["capabilities"]
            assert "write" not in qa["host"]["capabilities"]
            edit = backend._make_start_record(DesktopRequest("edit", "workbench.start",
                dict(workspacePath=str(workspace), prompt='修改 answer.txt。\n文件范围：["answer.txt"]')))
            assert "write" in edit["host"]["capabilities"]
        assert not list((tmp_path / "native").glob("tasks/*/authority-v05.sqlite3"))
    finally:
        backend.close()


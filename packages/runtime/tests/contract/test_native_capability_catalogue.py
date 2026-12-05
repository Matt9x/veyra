"""Settings report explicit host configuration without running tools or models."""
from zonghe_runtime.desktop.contracts import DesktopRequest
from zonghe_runtime.desktop.native_config import load_native_backend
from test_upg6_native_config import config_value, save_config


def test_unconfigured_optional_surfaces_are_not_reported_available(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    backend = load_native_backend(save_config(tmp_path, config_value(workspace, "http://127.0.0.1:8099/v1")), tmp_path / "native")
    try:
        result = backend.handle(DesktopRequest("capabilities", "settings.capabilities", {}))
        items = {item["id"]: item for item in result["items"]}
        assert items["read"]["available"]
        for name in ("write", "command", "verification", "sdk", "subagent", "extensions", "git", "jobs"):
            assert not items[name]["available"] and items[name]["reason"]
        assert not list((tmp_path / "native").glob("tasks/*/authority-v05.sqlite3"))
    finally:
        backend.close()


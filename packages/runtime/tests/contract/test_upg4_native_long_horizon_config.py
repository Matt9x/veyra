"""An explicit finite native task can qualify more than 100 model turns."""
import pytest
from pydantic import ValidationError

from zonghe_runtime.desktop.native_config import NativeHostConfig
from test_upg6_native_config import config_value, CORE, RUNTIME
from zonghe_runtime.desktop.facade import IntegratedDesktopFacade


def test_explicit_long_task_is_finite_and_does_not_change_default(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    value = config_value(workspace, "http://127.0.0.1:8080/v1")
    value.pop("task_max_turns")
    assert NativeHostConfig.model_validate(value).task_max_turns == 10
    value["task_max_turns"] = 128
    assert NativeHostConfig.model_validate(value).task_max_turns == 128
    for invalid in (0, 257, True):
        value["task_max_turns"] = invalid
        with pytest.raises(ValidationError):
            NativeHostConfig.model_validate(value)


def test_native_facade_accepts_the_same_explicit_bound_and_legacy_stays_10(tmp_path):
    facade = IntegratedDesktopFacade(core_root=CORE, runtime_root=RUNTIME,
        native_host_config=tmp_path / "host.json", task_max_turns=128)
    assert facade._task_max_turns == 128
    with pytest.raises(ValueError):
        IntegratedDesktopFacade(core_root=CORE, runtime_root=RUNTIME, task_max_turns=128)
    with pytest.raises(ValueError):
        IntegratedDesktopFacade(core_root=CORE, runtime_root=RUNTIME,
            native_host_config=tmp_path / "host.json", task_max_turns=257)

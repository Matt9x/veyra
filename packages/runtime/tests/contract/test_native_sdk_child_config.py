import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from test_upg6_native_config import config_value, save_config
from zonghe_runtime.desktop.native_config import NativeConfigError, load_native_backend


def _config(tmp_path):
    workspace=tmp_path/"workspace"
    workspace.mkdir()
    (workspace/"notes.txt").write_text("offline child fixture",encoding="utf-8")
    return workspace,config_value(workspace,"http://127.0.0.1:8765/v1")


def _child_native_capabilities():
    return {
        "sdk": {
            "enabled": True,
            "bounds": {"requests":0,"tool_calls":1,"tokens":0,"output_bytes":4096,"wall_seconds":5},
            "max_callbacks":3,
            "max_argument_bytes":1024,
            "max_output_bytes":2048,
        },
        "child": {
            "enabled": True,
            "provider_id":"synthetic-local",
            "depth":1,
            "aggregate_bounds":{"requests":2,"tool_calls":2,"tokens":100,"output_bytes":200000,"wall_seconds":60},
            "model_request_bounds":{"requests":1,"tool_calls":0,"tokens":50,"output_bytes":8192,"wall_seconds":30},
            "tool_call_bounds":{"requests":0,"tool_calls":1,"tokens":0,"output_bytes":4096,"wall_seconds":10},
            "max_model_requests":2,
            "max_actions":2,
            "context_chars":4096,
            "allowed_tools":["read_file"],
            "allowed_paths":["notes.txt"],
        },
    }


def _enable_command_for_sdk(config):
    config["capabilities"].append("command")
    config["tool_effects"]["run_code"]="NON_IDEMPOTENT_COMMAND"


def _enable_child(config):
    config["tool_effects"]["delegate_subagent"]="PURE_READ"


def test_native_capabilities_default_off_and_loader_has_no_core_side_effect(tmp_path):
    _workspace,config=_config(tmp_path)
    path=save_config(tmp_path,config)
    with patch("zonghe_runtime.desktop.native_config.WindowsCredentialStore",side_effect=AssertionError("must not resolve credentials")):
        backend=load_native_backend(path,tmp_path/"state")
    assert backend.config.sdk_config is None
    assert backend.config.native_child_config is None
    assert backend.config.provider_service.catalogue()[0].provider_id=="synthetic-local"


def test_enabled_sdk_and_child_load_typed_bounds_and_explicit_scope(tmp_path):
    _workspace,config=_config(tmp_path)
    _enable_command_for_sdk(config)
    _enable_child(config)
    config["native_capabilities"]=_child_native_capabilities()
    backend=load_native_backend(save_config(tmp_path,config),tmp_path/"state")
    sdk=backend.config.sdk_config
    child=backend.config.native_child_config
    assert sdk.bounds.tool_calls==1 and sdk.max_callbacks==3
    assert sdk.allowed_tool_ids==("read_file",)
    assert child.provider_id=="synthetic-local" and child.depth==1
    assert child.allowed_tool_ids==("read_file",) and child.allowed_paths==("notes.txt",)
    assert child.aggregate_bounds.requests==2 and child.aggregate_bounds.tool_calls==2


@pytest.mark.parametrize("mutation",[
    lambda c:c["native_capabilities"]["sdk"].update(max_callbacks=33),
    lambda c:c["native_capabilities"]["sdk"]["bounds"].update(tool_calls=True),
    lambda c:c["native_capabilities"]["child"].update(depth=2),
    lambda c:c["native_capabilities"]["child"].update(provider_id="unconfigured-provider"),
    lambda c:c["native_capabilities"]["child"].update(allowed_paths=["../.env"]),
    lambda c:c["native_capabilities"]["child"].update(allowed_tools=["apply_patch"]),
    lambda c:c["native_capabilities"]["child"].update(model_factory="callable-is-not-config"),
    lambda c:c["native_capabilities"]["child"]["aggregate_bounds"].update(requests=3),
])
def test_invalid_native_sdk_child_capabilities_fail_closed(tmp_path,mutation):
    _workspace,config=_config(tmp_path)
    _enable_command_for_sdk(config)
    _enable_child(config)
    config["native_capabilities"]=_child_native_capabilities()
    mutation(config)
    with pytest.raises(NativeConfigError):
        load_native_backend(save_config(tmp_path,config),tmp_path/"state")


def test_child_factory_builds_independent_model_without_parent_presentation(tmp_path):
    _workspace,config=_config(tmp_path)
    _enable_child(config)
    config["native_capabilities"]={"sdk":{"enabled":False},"child":_child_native_capabilities()["child"]}
    backend=load_native_backend(save_config(tmp_path,config),tmp_path/"state")
    provider=backend.config.provider_service
    parent_presentation=lambda *_:None
    provider.set_presentation(parent_presentation)
    with patch.object(provider,"_credential",side_effect=AssertionError("credential read during model construction")):
        first=backend.config.native_child_config.model_factory(child_id="child-a",objective="read notes")
        second=backend.config.native_child_config.model_factory(child_id="child-b",objective="read notes")
    assert first is not second
    assert first._transport is not second._transport
    assert first._history==second._history==[]
    assert first.on_presentation is None and second.on_presentation is None
    assert first.spec.provider_id==second.spec.provider_id=="synthetic-local"


def test_backend_binds_native_capabilities_to_facade_without_starting_core(tmp_path,monkeypatch):
    import zonghe_runtime.desktop.backend as backend_module
    _workspace,config=_config(tmp_path)
    _enable_command_for_sdk(config);_enable_child(config)
    config["native_capabilities"]=_child_native_capabilities()
    backend=load_native_backend(save_config(tmp_path,config),tmp_path/"state")
    captured={}
    class Facade:
        def __init__(self, **kwargs):
            captured.update(kwargs)
            self._session = SimpleNamespace(configure_advisory=lambda *_: None)

        def choose_workspace(self,_path):pass
        def start(self,**_kwargs):return None
        def stop(self):return 0
    monkeypatch.setattr(backend_module,"IntegratedDesktopFacade",Facade)
    workspace=backend.config.workspace_allowlist[0]
    record = {
        "task_id": "desktop-native-config",
        "payload": {"workspacePath": str(workspace), "prompt": "Read notes.txt"},
        "host": {},
    }
    backend._bind_facade(record)
    assert captured["sdk_config"] is backend.config.sdk_config
    assert captured["native_child_config"] is backend.config.native_child_config


def test_facade_passes_native_capabilities_only_to_runtime_session(tmp_path,monkeypatch):
    import zonghe_runtime.desktop.facade as facade_module
    from zonghe_runtime.desktop.facade import IntegratedDesktopFacade
    from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds
    workspace=tmp_path/"workspace";workspace.mkdir();(workspace/"notes.txt").write_text("fixture",encoding="utf-8")
    sdk=object();child=object();captured={}
    class RuntimeSessionCapture:
        def __init__(self,**kwargs):captured.update(kwargs);self.run_id="offline-session";self.recovery=None;self.admitted=False
        def open(self,**_kwargs):pass
        def attach_inbox(self):pass
    monkeypatch.setattr(facade_module,"RuntimeSession",RuntimeSessionCapture)
    facade=IntegratedDesktopFacade(core_root=Path("C:/core"),runtime_root=Path("C:/runtime"),
        default_meta_root=tmp_path/"meta",run_home=tmp_path/"run",native_host_config=tmp_path/"host.json",
        model_request_bounds=ResourceBounds(requests=1,tool_calls=0,tokens=50,output_bytes=4096,wall_seconds=20),
        tool_call_bounds=ResourceBounds(requests=0,tool_calls=1,tokens=0,output_bytes=4096,wall_seconds=20),
        sdk_config=sdk,native_child_config=child,use_workspace_catalogue=True)
    facade.choose_workspace(str(workspace))
    assert facade.start(spec_ref="task",idempotency_key="no-core-start") is None
    assert captured["sdk_config"] is sdk and captured["native_child_config"] is child

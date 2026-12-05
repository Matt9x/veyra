import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from zonghe_runtime.desktop.workspace_identity import core_workspace_identity


def test_explicit_readonly_route_supplies_future_generation_without_bootstrap(tmp_path):
    identity = dict(canonical_path=str(tmp_path), device="d", file_id="f", workspace_id="w",
        qualified=True, migration_state="NATIVE_ACCEPTING", route_revision=9, engine_generation=3, qualification_digest="a" * 64)
    with patch("zonghe_runtime.desktop.workspace_identity.subprocess.run", return_value=SimpleNamespace(returncode=0, stdout=json.dumps(identity).encode())) as run:
        value = core_workspace_identity(tmp_path, tmp_path / "workspace", registry=tmp_path / "registry.sqlite3")
    assert value["engine_generation"] == 3
    assert run.call_args.args[0][-2:] == ["--workspace-route", str(tmp_path / "registry.sqlite3")]
    assert not (tmp_path / "registry.sqlite3").exists()


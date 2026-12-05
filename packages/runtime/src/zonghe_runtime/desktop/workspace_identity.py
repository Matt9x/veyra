"""Read a physical workspace identity through the named Core metadata helper."""
import json
import os
from pathlib import Path
import subprocess
import sys


def core_workspace_identity(core_root, workspace, *, registry=None):
    environment = {key: os.environ[key] for key in ("SystemRoot", "WINDIR", "TEMP", "TMP") if key in os.environ}
    environment.update(PYTHONPATH=str(Path(core_root) / "src"), PYTHONNOUSERSITE="1")
    arguments = [sys.executable, "-B", "-m", "veritas.zr_abi_v05", "--workspace-identity", str(workspace)]
    if registry is not None:
        if not Path(registry).is_absolute():
            raise ValueError("WORKSPACE_REGISTRY_INVALID")
        arguments.extend(["--workspace-route", str(registry)])
    result = subprocess.run(arguments, stdin=subprocess.DEVNULL,
        env=environment, shell=False, capture_output=True, timeout=10)
    if result.returncode != 0 or len(result.stdout) > 8192:
        raise ValueError("WORKSPACE_IDENTITY_UNAVAILABLE")
    identity = json.loads(result.stdout.decode("utf-8", errors="strict"))
    keys = {"canonical_path", "device", "file_id", "workspace_id"}
    if registry is not None:
        keys |= {"qualified", "migration_state", "route_revision", "engine_generation", "qualification_digest"}
    if type(identity) is not dict or set(identity) != keys:
        raise ValueError("WORKSPACE_IDENTITY_INVALID")
    if type(identity["workspace_id"]) is not str or not identity["workspace_id"]:
        raise ValueError("WORKSPACE_IDENTITY_INVALID")
    if registry is not None and (type(identity["engine_generation"]) is not int or identity["engine_generation"] < 1
        or type(identity["qualified"]) is not bool or type(identity["route_revision"]) is not int or identity["route_revision"] < 0):
        raise ValueError("WORKSPACE_ROUTE_INVALID")
    return identity

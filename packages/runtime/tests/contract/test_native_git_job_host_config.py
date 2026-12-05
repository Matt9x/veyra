"""Host configuration reaches the Native service without spawning any tool."""
import shutil
import sys
from unittest.mock import patch

import pytest

from zonghe_runtime.desktop.native_config import load_native_backend, NativeConfigError
from zonghe_runtime.runtime.native_git import NativeGitConfig
from zonghe_runtime.runtime.native_jobs import NativeJobConfig
from zonghe_runtime.desktop.contracts import DesktopRequest
from test_upg6_native_config import config_value, save_config


def configured(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    value = config_value(workspace, "http://127.0.0.1:8099/v1")
    value["capabilities"] = ["read", "command"]
    value["tool_effects"].update(git_status="PURE_READ", git_diff="PURE_READ",
        job_start="NON_IDEMPOTENT_COMMAND", job_list="PURE_READ", job_output="PURE_READ", job_kill="NON_IDEMPOTENT_COMMAND")
    value["git"] = dict(enabled=True, git_executable=shutil.which("git") or sys.executable,
        repo_local_config_sha256="0" * 64, max_output_bytes=65536, max_timeout_s=30)
    value["jobs"] = dict(enabled=True, executables=[dict(alias="python", path=sys.executable)],
        max_lifetime_s=30, max_output_bytes=65536, max_live_jobs=3, max_total_jobs=128)
    return value


def test_explicit_git_and_job_limits_reach_typed_backend_config_without_execution(tmp_path):
    value = configured(tmp_path)
    with patch("zonghe_runtime.desktop.native_config.WindowsCredentialStore", side_effect=AssertionError("no credentials")), \
         patch("subprocess.Popen", side_effect=AssertionError("configuration must not spawn")):
        backend = load_native_backend(save_config(tmp_path, value), tmp_path / "native")
    try:
        assert isinstance(backend.config.native_git_config, NativeGitConfig)
        assert isinstance(backend.config.native_job_config, NativeJobConfig)
        assert backend.config.native_git_config.repo_local_config_sha256 == "0" * 64
        assert backend.config.native_job_config.max_live_jobs == 3
        assert not list((tmp_path / "native").glob("tasks/*/authority-v05.sqlite3"))
    finally:
        backend.close()


def test_host_start_record_binds_only_trusted_git_job_configuration(tmp_path):
    value = configured(tmp_path)
    with patch("zonghe_runtime.desktop.native_config.WindowsCredentialStore", side_effect=AssertionError("no credentials")):
        backend = load_native_backend(save_config(tmp_path, value), tmp_path / "native")
    try:
        identity = dict(workspace_id="workspace-host-fixture", engine_generation=1, qualified=False)
        with patch("zonghe_runtime.desktop.workspace_identity.core_workspace_identity", return_value=identity), \
             patch("subprocess.Popen", side_effect=AssertionError("preparing a Host record must not execute a tool")):
            record = backend._make_start_record(DesktopRequest("host-config", "workbench.start",
                dict(workspacePath=value["workspace_allowlist"][0], prompt="请只读查看工作区。")))
        host = record["host"]
        from zonghe_runtime.runtime.real_core_client_v05 import GitReadContract, JobContract
        git = GitReadContract.model_validate(host["git_read_contract"])
        jobs = JobContract.model_validate(host["job_contract"])
        assert git.program_version == "git-read-v1"
        assert git.host_executable == backend.config.native_git_config.git_executable
        assert git.repo_local_config_sha256 == "0" * 64
        assert git.tool_operations == {"git_status": "status", "git_diff": "diff"}
        assert jobs.executables == {"python": sys.executable}
        assert jobs.max_lifetime_s == backend.config.native_job_config.max_lifetime_s
        assert host["command_executables"] == {}
        assert not any(key in record["payload"] for key in ("git_read_contract", "job_contract"))
    finally:
        backend.close()


@pytest.mark.parametrize("change", [
    lambda value: value["git"].update(repo_local_config_sha256="unreviewed"),
    lambda value: value["git"].update(git_executable="git"),
    lambda value: value["git"].update(env={"SYNTHETIC": "not allowed"}),
    lambda value: value["git"].update(max_output_bytes=65537),
    lambda value: value["jobs"].update(max_live_jobs=4),
    lambda value: value["jobs"].update(max_lifetime_s=31),
    lambda value: value["jobs"].update(adopt_pid=1),
    lambda value: value.update(capabilities=["read"]),
])
def test_invalid_or_unbounded_git_job_configuration_never_creates_state(tmp_path, change):
    value = configured(tmp_path)
    change(value)
    with pytest.raises(NativeConfigError):
        load_native_backend(save_config(tmp_path, value), tmp_path / "native")
    assert not (tmp_path / "native").exists()

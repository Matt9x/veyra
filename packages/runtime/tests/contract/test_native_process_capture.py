"""Native process facts come from owned OS handles, not guest output."""
import os
from pathlib import Path
import sys
from unittest.mock import Mock, patch

import pytest

from zonghe_runtime.runtime.native_commands import NativeCommandAdapter, NativeCommandConfig
from zonghe_runtime.runtime.native_commands import _command_environment
from zonghe_runtime.runtime.tool_adapters import _OwnedProcessTree
from zonghe_runtime.runtime.tools import ToolInvocation


def test_capture_has_actual_executable_cwd_and_reclamation(tmp_path):
    adapter = NativeCommandAdapter(workspace_root=tmp_path,
        config=NativeCommandConfig(executables=(("python", sys.executable),)))
    args = {"argv": ["python", "-I", "-c", "print('known')"], "cwd": ".", "timeout_s": 5}
    adapter.invoke(ToolInvocation("actual-attempt", "run_command", "d", args))
    capture = adapter.last_capture
    assert capture.attempt_id == "actual-attempt"
    assert capture.execution_argv == (sys.executable, "-I", "-c", "print('known')")
    assert Path(capture.execution_cwd) == tmp_path.resolve()
    assert capture.ownership_mechanism == ("windows_job" if os.name == "nt" else "process_group")
    assert capture.reclaimed and capture.capture_complete


@pytest.mark.parametrize("terminate,close", [(0, 1), (1, 0)])
def test_failed_job_api_cannot_report_known_reclamation(terminate, close):
    tree = _OwnedProcessTree()
    tree._job = 123
    tree._mechanism = "job_object"
    tree._process = Mock(pid=10)
    tree._process.poll.return_value = 0
    kernel = Mock()
    kernel.TerminateJobObject.return_value = terminate
    kernel.CloseHandle.return_value = close
    with patch("zonghe_runtime.runtime.tool_adapters._kernel32", return_value=kernel):
        assert tree.reclaim_owned() is False
        assert tree.reclaimed_known is False
        # Repeated cleanup returns the original uncertainty, not a fresh success.
        assert tree.reclaim_owned() is False


def test_host_environment_factory_does_not_accept_model_environment(tmp_path):
    config = NativeCommandConfig(executables=(("python", sys.executable),))
    def environment(value):
        assert value is config
        return dict(_command_environment(value.executables), NATIVE_SYNTHETIC_FLAG="host")
    adapter = NativeCommandAdapter(workspace_root=tmp_path, config=config, trusted_environment_for=environment)
    args = dict(argv=["python", "-I", "-c", "import os;print(os.getenv('NATIVE_SYNTHETIC_FLAG'))"], cwd=".", timeout_s=5)
    adapter.invoke(ToolInvocation("a", "run_command", "d", args))
    assert adapter.last_capture.stdout.strip() == b"host"
    with patch("zonghe_runtime.runtime.tool_adapters.subprocess.Popen") as start:
        refused = adapter.invoke(ToolInvocation("b", "run_command", "d", dict(args, env={"NATIVE_SYNTHETIC_FLAG": "guest"})))
    assert refused.failed and adapter.last_capture is None
    start.assert_not_called()


def test_actual_executable_ref_uses_the_canonical_host_path(tmp_path):
    executable = Path(sys.executable)
    configured = str(executable.parent / ".." / executable.parent.name / executable.name)
    adapter = NativeCommandAdapter(workspace_root=tmp_path,
        config=NativeCommandConfig(executables=(("python", configured),)))
    adapter.invoke(ToolInvocation("canonical", "run_command", "d",
        dict(argv=["python", "-I", "-c", "print('ok')"], cwd=".", timeout_s=5)))
    assert adapter.last_capture.execution_argv[0] == str(executable.resolve())

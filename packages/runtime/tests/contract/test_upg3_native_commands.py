"""Real native command capture: bounded bytes, OS exit and owned cancellation."""
import os
import sys
import threading
import time
from unittest.mock import patch

import pytest

from zonghe_runtime.runtime.native_commands import NativeCommandAdapter, NativeCommandConfig
from zonghe_runtime.runtime.tools import ToolInvocation


def adapter(root, **kwargs):
    return NativeCommandAdapter(workspace_root=root, config=NativeCommandConfig(
        executables=(("python", sys.executable),), **kwargs))


def call(tool="run_tests", code="print('ok')", **args):
    argv = ["python", "-I", "-c", code]
    arguments = dict(commands=[argv], cwd=".", timeout_s=5) if tool == "run_tests" else dict(argv=argv, cwd=".", timeout_s=5)
    arguments.update(args)
    return ToolInvocation("attempt-1", tool, "digest", arguments)


def test_actual_nonzero_and_invalid_utf8_remain_raw(tmp_path):
    runner = adapter(tmp_path)
    result = runner.invoke(call(code="import os,sys;os.write(1,b'\\xff\\r\\n');os.write(2,b'bad\\x00');sys.exit(1)"))
    capture = runner.last_capture
    assert capture.stdout == b"\xff\r\n" and capture.stderr == b"bad\x00"
    assert capture.exit_code == 1 and capture.status == "FAILED"
    assert capture.capture_complete and result.capture_complete
    assert result.failed and not result.outcome_unknown
    assert capture.observed_bytes == 7 and result.output_bytes == 7
    assert "tree=job_object:reclaimed=True" in capture.process_receipt if os.name == "nt" else capture.process_receipt


def test_untrusted_parent_environment_not_forwarded(tmp_path, monkeypatch):
    monkeypatch.setenv("NATIVE_COMMAND_SYNTHETIC_SECRET", "do-not-inherit")
    runner = adapter(tmp_path)
    runner.invoke(call("run_command", "import os;print(os.getenv('NATIVE_COMMAND_SYNTHETIC_SECRET','ABSENT'))"))
    assert runner.last_capture.stdout.strip() == b"ABSENT"


@pytest.mark.parametrize("arguments", [dict(commands=[[sys.executable, "-c", "print(1)"]], cwd=".."),
    dict(commands=[["unknown-program", "-c", "print(1)"]]), dict(commands=[["python", 1]]),
    dict(commands=[["python", "-c", "print(1)"], ["python", "-c", "print(2)"]])])
def test_invalid_command_never_starts(tmp_path, arguments):
    runner = adapter(tmp_path)
    with patch("zonghe_runtime.runtime.tool_adapters.subprocess.Popen") as start:
        outcome = runner.invoke(ToolInvocation("a", "run_tests", "d", arguments))
    start.assert_not_called()
    assert outcome.failed and runner.last_capture is None


def test_output_limit_retains_only_bounded_original_prefix(tmp_path):
    runner = adapter(tmp_path, max_output_bytes=1024)
    outcome = runner.invoke(call(code="import os;os.write(1,b'a'*2000000);os.write(2,b'b'*2000000)"))
    capture = runner.last_capture
    assert len(capture.stdout) + len(capture.stderr) <= 1024
    assert capture.observed_bytes > 1024
    assert not capture.capture_complete and capture.status == "OUTCOME_UNKNOWN"
    assert outcome.outcome_unknown and "OUTPUT_LIMIT" in capture.reason


def test_cancel_reclaims_detached_descendant_and_keeps_unknown(tmp_path):
    marker = tmp_path / "descendant.txt"
    runner = adapter(tmp_path)
    code = ("import subprocess,sys,time,pathlib;"
        "subprocess.Popen([sys.executable,'-I','-c',\"import time,pathlib;time.sleep(1.8);pathlib.Path('descendant.txt').write_text('escaped')\"],creationflags=8 if sys.platform=='win32' else 0);"
        "print('ready',flush=True);time.sleep(15)")
    results = []
    thread = threading.Thread(target=lambda: results.append(runner.invoke(call(code=code))))
    thread.start()
    deadline = time.monotonic() + 4
    while runner.active_pid is None and time.monotonic() < deadline:
        time.sleep(.01)
    assert runner.active_pid
    time.sleep(.2)
    before = time.monotonic()
    runner.cancel()
    thread.join(3)
    assert not thread.is_alive() and time.monotonic() - before < 3
    assert results[0].outcome_unknown
    assert runner.last_capture.reason == "CANCELLED"
    time.sleep(2)
    assert not marker.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows owned Job requirement")
def test_no_job_refuses_before_popen(tmp_path):
    runner = adapter(tmp_path)
    with patch("zonghe_runtime.runtime.tool_adapters._create_job_object", return_value=None), patch("zonghe_runtime.runtime.tool_adapters.subprocess.Popen") as start:
        result = runner.invoke(call())
    start.assert_not_called()
    assert result.outcome_unknown and runner.last_capture is None


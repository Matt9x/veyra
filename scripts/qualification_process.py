"""Run one qualification batch with a wall-clock limit and combined output."""

from __future__ import annotations

import os
import signal
import subprocess
import tempfile
from pathlib import Path
from typing import BinaryIO


def run_test_process(
    command: tuple[str, ...], cwd: Path, env: dict[str, str], timeout_s: int
) -> tuple[int, str]:
    # A file also preserves the output when a descendant inherits stdout and
    # remains alive after its pytest parent is terminated.
    with tempfile.TemporaryFile() as output:
        process = subprocess.Popen(
            command,
            cwd=cwd,
            env=env,
            stdout=output,
            stderr=subprocess.STDOUT,
            start_new_session=os.name != "nt",
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
        )
        try:
            returncode = process.wait(timeout=timeout_s)
        except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
            _terminate_tree(process, output)
            if isinstance(exc, KeyboardInterrupt):
                raise
            returncode = 124
        output.seek(0)
        return returncode, output.read().decode("utf-8", errors="replace")


def _terminate_tree(process: subprocess.Popen, output: BinaryIO) -> None:
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill.exe", "/T", "/F", "/PID", str(process.pid)],
                stdout=output,
                stderr=subprocess.STDOUT,
                timeout=15,
                check=False,
            )
        else:
            os.killpg(process.pid, signal.SIGKILL)
    except (OSError, subprocess.TimeoutExpired):
        pass
    if process.poll() is None:
        process.kill()
    process.wait(timeout=15)

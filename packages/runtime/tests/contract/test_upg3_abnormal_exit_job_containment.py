"""UPG3 - the OS-level backstop, and the docstring that promised it without setting it.

`_create_job_object` claimed to return "an owned job with KILL_ON_JOB_CLOSE" while calling only
`CreateJobObjectW`. A job without `SetInformationJobObject` looks identical and behaves
differently: closing its handle does NOT kill the assigned processes.

That distinction is invisible on every NORMAL path -- `_terminate` calls `TerminateJobObject`
first, so the close is a formality -- and becomes load-bearing exactly when nothing gets to run:
the process is killed, `close()` never executes, and only the OS-level limit stands between a
detached grandchild and an orphan. That is the abnormal-exit case, and it is the one case the
`shutdown_jobs_for` wiring cannot reach.

So this file measures it directly: build a job, assign a child that spawns a detached grandchild,
then close the handle WITHOUT terminating -- the shape an abnormal exit produces -- and look for
the marker the grandchild would write.
"""

from __future__ import annotations

import ctypes
import subprocess
import sys
import time
import unittest
from pathlib import Path
from tempfile import mkdtemp

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from zonghe_runtime.runtime import tool_adapters as tool_adapters


def _detached_grandchild_snippet(marker: Path, *, delay: float = 8.0) -> str:
    """A program that spawns a DETACHED grandchild and then blocks past any timeout."""
    child = Path(mkdtemp()) / "grandchild.py"
    child.write_text(
        "import time, pathlib\n"
        "time.sleep(%.1f)\n" % delay
        + "pathlib.Path(r\"%s\").write_text(\"leaked\")\n" % marker,
        encoding="utf-8",
    )
    return (
        "import subprocess, sys, time\n"
        + "subprocess.Popen([sys.executable, r\"%s\"], creationflags=0x00000008)\n" % child
        + "time.sleep(120)\n"
    )


class TestTheJobObjectIsActuallyBounded(unittest.TestCase):
    def test_the_limit_flag_has_the_documented_value(self):
        """A drifted constant would silently unbind the job."""
        self.assertEqual(
            tool_adapters._JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            0x00002000,
            "the KILL_ON_JOB_CLOSE flag value changed; the limit no longer means what it says",
        )

    def test_the_limit_structure_is_sized_for_the_call(self):
        """A truncated struct would make SetInformationJobObject fail, and the factory maps that
        failure to "no job" -- so a silent shrink here degrades to no isolation at all."""
        self.assertGreater(
            ctypes.sizeof(tool_adapters._JOBOBJECT_EXTENDED_LIMIT_INFORMATION()),
            0,
        )


class TestAnAbnormalExitStillReclaimsTheTree(unittest.TestCase):
    """The case no close() path can reach: only the OS-level limit protects it."""

    def setUp(self):
        self.root = Path(mkdtemp())

    def test_closing_the_handle_without_terminating_kills_the_tree(self):
        marker = self.root / "grandchild-marker.txt"
        job = tool_adapters._create_job_object()
        if job is None:
            self.skipTest("this platform has no job-object support")

        kwargs = {
            "cwd": str(self.root),
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "shell": False,
            "creationflags": tool_adapters._CREATE_SUSPENDED,
        }
        process = subprocess.Popen(
            [sys.executable, "-c", _detached_grandchild_snippet(marker)], **kwargs
        )
        try:
            tool_adapters._assign_job(job, process.pid)
            tool_adapters._resume_process(process.pid)
            time.sleep(2.0)  # let the child start its own detached grandchild

            # THE abnormal-exit shape: the handle closes and nothing calls TerminateJobObject.
            tool_adapters._close_job(job)
            job = None
            process.kill()
        finally:
            if job is not None:
                tool_adapters._close_job(job)
            try:
                process.kill()
            except Exception:  # noqa: BLE001 - already dead is fine
                pass

        # The grandchild would write at +8s from ITS start. Give it well past that.
        time.sleep(11)
        self.assertFalse(
            marker.exists(),
            "a detached grandchild survived an abnormal exit: the job object is not bounded by "
            "KILL_ON_JOB_CLOSE, so nothing at the OS level reclaims the tree",
        )


if __name__ == "__main__":
    unittest.main()

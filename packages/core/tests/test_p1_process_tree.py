"""P1-2 probes: Windows Job Object process-tree isolation.

Probe design
------------
Every "the tree is gone" probe uses a **file sentinel** rather than a pid check.
The grandchild sleeps, then writes a file.  A pid check can be defeated by pid
reuse and needs a second Win32 call to interpret; a file that was never written
cannot be explained away.  The cost is wall-clock time, which is why the delays
are small.

`test_without_isolation_the_grandchild_survives_the_timeout` is the **control**.
Without it the isolation probe could pass vacuously -- e.g. if the generated
grandchild script had a typo, the sentinel would never appear for the wrong
reason.  The control proves the sentinel mechanism works and that isolation is
what makes the difference (ARCHITECTURE-INVARIANTS I16 / I19).
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from veritas import process_tree
from veritas.subprocess_util import run_bounded

IS_WINDOWS = sys.platform == "win32"
PY = sys.executable


def _write_after_delay_script(sentinel: Path, delay_s: float) -> str:
    """A process that sleeps, then proves it was alive by writing `sentinel`."""
    return (
        "import pathlib, time\n"
        f"time.sleep({delay_s!r})\n"
        f"pathlib.Path({str(sentinel)!r}).write_text('survived', encoding='utf-8')\n"
    )


def _tree_child_script(sentinel: Path, *, delay_s: float, parent_sleep_s: float) -> str:
    """A child that spawns a grandchild, then outlives any sane timeout itself."""
    grandchild = _write_after_delay_script(sentinel, delay_s)
    return (
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, '-c', {grandchild!r}])\n"
        f"time.sleep({parent_sleep_s!r})\n"
    )


def _breakaway_child_script(
    sentinel: Path, status: Path, *, delay_s: float, parent_sleep_s: float
) -> str:
    """A child that tries to detach its grandchild from the job.

    The outcome of the attempt is recorded to `status` *before* the sleep, so
    the test can report which branch actually ran instead of guessing.  When the
    breakaway is refused the child falls back to a normal spawn, so the probe
    covers both halves of the guarantee: the escape is refused, and the
    grandchild that does get created still dies with the tree.
    """
    grandchild = _write_after_delay_script(sentinel, delay_s)
    return (
        "import pathlib, subprocess, sys, time\n"
        f"status = pathlib.Path({str(status)!r})\n"
        f"argv = [sys.executable, '-c', {grandchild!r}]\n"
        "try:\n"
        "    subprocess.Popen(argv, creationflags=subprocess.CREATE_BREAKAWAY_FROM_JOB)\n"
        "    status.write_text('breakaway-accepted', encoding='utf-8')\n"
        "except OSError as exc:\n"
        "    status.write_text('breakaway-denied winerror=%s' % exc.winerror, encoding='utf-8')\n"
        "    subprocess.Popen(argv)\n"
        f"time.sleep({parent_sleep_s!r})\n"
    )


class RunBoundedDefaultPathTests(unittest.TestCase):
    """Requirement 2: `isolate=False` (the default) is unchanged."""

    def test_success_still_returns_completed_like(self):
        completed = run_bounded([PY, "-c", "print('hello')"], timeout_s=30)
        self.assertFalse(completed.timed_out)
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout.strip(), "hello")
        self.assertEqual(completed.stderr, "")
        self.assertEqual(completed.args, [PY, "-c", "print('hello')"])

    def test_non_zero_exit_is_still_reported(self):
        completed = run_bounded([PY, "-c", "import sys; sys.exit(7)"], timeout_s=30)
        self.assertFalse(completed.timed_out)
        self.assertEqual(completed.returncode, 7)

    def test_timeout_still_returns_instead_of_hanging(self):
        started = time.monotonic()
        completed = run_bounded([PY, "-c", "import time; time.sleep(60)"], timeout_s=2)
        elapsed = time.monotonic() - started
        self.assertTrue(completed.timed_out)
        self.assertLess(elapsed, 20, "the timeout path must always return")

    def test_isolated_execution_succeeds_or_refuses_when_unavailable(self):
        argv = [PY, "-c", "print('isolated')"]
        if not process_tree.ISOLATION_SUPPORTED:
            with self.assertRaisesRegex(process_tree.ProcessTreeIsolationError, "NOT_SUPPORTED"):
                run_bounded(argv, timeout_s=30, isolate=True)
            return
        completed = run_bounded(argv, timeout_s=30, isolate=True)
        self.assertFalse(completed.timed_out)
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout.strip(), "isolated")


@unittest.skipUnless(IS_WINDOWS, "Windows Job Objects only")
class JobObjectIsolationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_grandchild_does_not_survive_the_timeout(self):
        """Requirement 1: the whole tree dies, not just the direct child."""
        sentinel = self.root / "grandchild-survived.txt"
        child = _tree_child_script(sentinel, delay_s=3.0, parent_sleep_s=60.0)

        started = time.monotonic()
        completed = run_bounded([PY, "-c", child], timeout_s=2, isolate=True)
        elapsed = time.monotonic() - started

        self.assertTrue(completed.timed_out)
        # A surviving grandchild holds the inherited pipe write end, so the
        # drain inside run_bounded would have blocked ~15s. Returning fast is
        # itself evidence that the tree is gone.
        self.assertLess(elapsed, 10, f"drain blocked; a grandchild probably survived ({elapsed:.1f}s)")

        time.sleep(5)  # longer than the grandchild's delay
        self.assertFalse(
            sentinel.exists(),
            "the grandchild outlived the job: it wrote its sentinel after the timeout",
        )

    def test_without_isolation_the_grandchild_survives_the_timeout(self):
        """Control: proves the sentinel probe above can actually detect escape."""
        sentinel = self.root / "grandchild-survived.txt"
        child = _tree_child_script(sentinel, delay_s=3.0, parent_sleep_s=60.0)

        completed = run_bounded([PY, "-c", child], timeout_s=2)
        self.assertTrue(completed.timed_out)

        time.sleep(5)
        self.assertTrue(
            sentinel.exists(),
            "control failed: without isolation the grandchild should have outlived the timeout",
        )

    def test_breakaway_child_cannot_escape_the_job(self):
        """Requirement 4: `CREATE_BREAKAWAY_FROM_JOB` must not detach a child."""
        sentinel = self.root / "breakaway-escaped.txt"
        status = self.root / "breakaway-status.txt"
        child = _breakaway_child_script(
            sentinel, status, delay_s=3.0, parent_sleep_s=60.0
        )

        completed = run_bounded([PY, "-c", child], timeout_s=2, isolate=True)
        self.assertTrue(completed.timed_out)

        time.sleep(5)
        self.assertTrue(status.exists(), "the breakaway probe never ran")
        observed = status.read_text(encoding="utf-8")
        print(f"\n[breakaway probe] child reported: {observed}")
        self.assertTrue(
            observed.startswith("breakaway-"),
            f"probe wrote an unexpected status: {observed!r}",
        )
        self.assertFalse(
            sentinel.exists(),
            f"a breakaway grandchild escaped the job (probe reported {observed!r})",
        )

    def test_job_creation_failure_is_fatal_and_the_child_never_runs(self):
        """Requirement 3: fail-closed, with the child proven not to have run."""
        sentinel = self.root / "child-ran.txt"
        child = (
            "import pathlib\n"
            f"pathlib.Path({str(sentinel)!r}).write_text('ran', encoding='utf-8')\n"
        )

        with mock.patch.object(
            process_tree,
            "create_job_object",
            side_effect=process_tree.ProcessTreeIsolationError("forced failure"),
        ):
            with self.assertRaises(process_tree.ProcessTreeIsolationError):
                run_bounded([PY, "-c", child], timeout_s=30, isolate=True)

        time.sleep(1)
        self.assertFalse(
            sentinel.exists(),
            "fail-closed must not start the child unisolated",
        )

    def test_assign_failure_is_fatal_and_the_child_never_runs(self):
        """Fail-closed also covers "the child could not be put in the job"."""
        sentinel = self.root / "child-ran.txt"
        child = (
            "import pathlib\n"
            f"pathlib.Path({str(sentinel)!r}).write_text('ran', encoding='utf-8')\n"
        )

        with mock.patch.object(
            process_tree.JobObject,
            "assign",
            side_effect=process_tree.ProcessTreeIsolationError("forced assign failure"),
        ):
            with self.assertRaises(process_tree.ProcessTreeIsolationError):
                run_bounded([PY, "-c", child], timeout_s=30, isolate=True)

        time.sleep(1)
        self.assertFalse(
            sentinel.exists(),
            "a child that could not be assigned must be killed, not left running",
        )

    def test_non_windows_platform_is_explicitly_not_supported(self):
        with mock.patch.object(process_tree, "ISOLATION_SUPPORTED", False):
            with self.assertRaises(process_tree.ProcessTreeIsolationError) as ctx:
                process_tree.create_job_object()
        self.assertIn("NOT_SUPPORTED", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()

"""UPG3 - run_code: an owned process TREE, proven with real process evidence.

UPG0 defect #4 was that `process.kill()` kills the DIRECT child only, so a snippet that spawned a
detached grandchild left it running. Section 5.2 makes process-tree reclamation mandatory for an
authorised command, and the UPG0 exit condition is explicit that "pure handler return does not
count as passing" -- the evidence must be a real process, not an assertion about one.

The headline test starts a grandchild and checks that its delayed marker never appears after
reclamation. On Windows the grandchild is detached from its console inside the owning Job
Object. On POSIX it remains inside the owning process group.
"""

from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path
from tempfile import mkdtemp

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from zonghe_runtime.runtime.tool_adapters import RunCodeAdapter
from zonghe_runtime.runtime.tools import ToolInvocation


def _invocation(attempt_id: str, **args) -> ToolInvocation:
    return ToolInvocation(attempt_id=attempt_id, tool_id="run_code", args_digest="d", args=args)


class _WithWorkspace(unittest.TestCase):
    def setUp(self):
        self.root = Path(mkdtemp())

    def _grandchild_snippet(self, marker: Path, *, delay: float = 8.0) -> str:
        """Spawn a grandchild in the runtime-owned process tree."""
        child = self.root / "grandchild.py"
        child.write_text(
            "import time, pathlib\n"
            "time.sleep(%.1f)\n" % delay
            + "pathlib.Path(r\"%s\").write_text(\"leaked\")\n" % marker,
            encoding="utf-8",
        )
        return (
            "import subprocess, sys, time\n"
            f"subprocess.Popen([sys.executable, {str(child)!r}], "
            "creationflags=subprocess.DETACHED_PROCESS if sys.platform == 'win32' else 0)\n"
            "time.sleep(60)\n"
        )


class TestASnippetRunsAndReportsItsExit(_WithWorkspace):
    def test_stdout_is_returned_with_a_zero_exit(self):
        adapter = RunCodeAdapter(workspace_root=self.root, timeout_s=30)

        outcome = adapter.invoke(_invocation("rc1", code="print(1 + 1)"))

        self.assertFalse(outcome.failed)
        self.assertIn("2", outcome.payload)
        self.assertIn("exit(0)", outcome.effect_receipt)

    def test_a_nonzero_exit_is_a_failure_not_an_exception(self):
        adapter = RunCodeAdapter(workspace_root=self.root, timeout_s=30)

        outcome = adapter.invoke(_invocation("rc1", code="raise SystemExit(3)"))

        self.assertTrue(outcome.failed)
        self.assertFalse(outcome.outcome_unknown, "a clean non-zero exit is KNOWN, not UNKNOWN")
        self.assertIn("exit(3)", outcome.effect_receipt)

    def test_stderr_is_carried_back(self):
        adapter = RunCodeAdapter(workspace_root=self.root, timeout_s=30)

        outcome = adapter.invoke(
            _invocation("rc1", code="import sys; sys.stderr.write('bad\n')")
        )

        self.assertIn("bad", outcome.payload)

    def test_an_empty_snippet_is_refused(self):
        adapter = RunCodeAdapter(workspace_root=self.root)

        outcome = adapter.invoke(_invocation("rc1", code="   "))

        self.assertTrue(outcome.failed)
        self.assertEqual(outcome.effect_receipt, "")


class TestATimeoutIsUnknownAndStillReclaims(_WithWorkspace):
    def test_a_timeout_reports_unknown_rather_than_failure(self):
        """Section 14: the snippet may have had its effect before the deadline."""
        adapter = RunCodeAdapter(workspace_root=self.root, timeout_s=3)

        outcome = adapter.invoke(_invocation("rc1", code="import time; time.sleep(60)"))

        self.assertTrue(outcome.outcome_unknown, "a timeout is UNKNOWN, not a proven failure")
        self.assertIn("timeout", outcome.effect_receipt)


class TestTheProcessTreeIsActuallyReclaimed(_WithWorkspace):
    """UPG0 defect #4, restated as a measurement instead of a promise."""

    def test_an_owned_grandchild_does_not_survive_the_parent(self):
        marker = self.root / "grandchild-marker.txt"
        adapter = RunCodeAdapter(workspace_root=self.root, timeout_s=4)

        started = time.time()
        outcome = adapter.invoke(
            _invocation("rc1", code=self._grandchild_snippet(marker, delay=8.0))
        )
        elapsed = time.time() - started

        self.assertTrue(outcome.outcome_unknown)
        self.assertLess(elapsed, 30, "the call must return on its timeout, not wait for the child")
        self.assertIn("reclaimed=True", outcome.effect_receipt)

        # The grandchild would write at +8s from ITS start. Give it well past that, then look.
        time.sleep(12)
        self.assertFalse(
            marker.exists(),
            "an owned grandchild survived its parent: the process tree is not owned",
        )

    def test_the_receipt_names_the_reclamation_mechanism(self):
        """A reader must be able to tell a proven reclamation from an attempted one."""
        adapter = RunCodeAdapter(workspace_root=self.root, timeout_s=30)

        outcome = adapter.invoke(_invocation("rc1", code="pass"))

        self.assertIn("tree=", outcome.effect_receipt)
        self.assertIn("reclaimed=True", outcome.effect_receipt)


if __name__ == "__main__":
    unittest.main()

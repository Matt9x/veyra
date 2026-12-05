"""UPG0-D — run_code owns its process tree, and a killed call reclaims every descendant.

Plan: §5.2 (process-tree reclamation is mandatory), §10.1 A11, §9 UPG0 bullet 5.
The plan is explicit that a handler returning is not evidence:

    "Real Windows descendant-process cleanup has process evidence; a handler simply
     returning does not count as passing."

So this module does not assert on a return value. It spawns a snippet whose GRANDCHILD
deliberately outlives its parent and writes a marker file after a delay, lets the call die,
and then checks the FILESYSTEM for a survivor. A grandchild that was reclaimed never writes.

The defect this was written against: _run_code spawned a bare child and, on timeout/cancel,
called process.kill() — which kills only the direct PID. The detached grandchild survived.
The fix routes the child through an owned Job Object (CREATE_SUSPENDED -> assign -> resume),
so TerminateJobObject takes the whole tree.

The tests are Windows-specific because the mechanism is (Job Objects). On another platform
the Job Object path is not exercised and the module skips rather than claiming a pass it did
not earn.
"""

import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from veritas.contracts import ObservationStatus
from veritas.tools import ToolRuntime

IS_WINDOWS = sys.platform == "win32"
#: DETACHED_PROCESS. The grandchild deliberately inherits no console and no pipe, which is
#: exactly the case a "kill the direct child and hope" implementation fails on.
DETACHED_PROCESS = 0x00000008


def grandchild_snippet(marker: Path, *, delay_s: int = 10) -> str:
    """A snippet that starts a detached grandchild, then outlives the call's timeout.

    The marker path and the inner program are injected through a JSON literal rather
    than by string-formatting a nested source line. Nesting quotes inside the snippet
    is how the first version of this test managed to fail at line 1 and report a
    mysterious exit 1 instead of a timeout -- the reclamation it was measuring never
    ran. JSON quoting keeps the generated source valid by construction.
    """
    import json

    inner = (
        "import time\n"
        "from pathlib import Path\n"
        f"time.sleep({delay_s})\n"
        f"Path({json.dumps(str(marker))}).write_text('alive')\n"
    )
    return (
        "import subprocess, sys, time\n"
        f"inner = {json.dumps(inner)}\n"
        f"gc = subprocess.Popen([sys.executable, '-c', inner], creationflags={DETACHED_PROCESS})\n"
        "print('grandchild started', gc.pid, flush=True)\n"
        "time.sleep(60)\n"
    )


@unittest.skipUnless(IS_WINDOWS, "the process-tree mechanism under test is a Windows Job Object")
class TestRunCodeProcessTreeReclamation(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.runtime = ToolRuntime(self.root, allow_commands=True)

    def tearDown(self):
        self.temp.cleanup()

    def test_a_timed_out_run_code_reclaims_its_detached_grandchild(self):
        """A11: the owned tree is reclaimed, proven by the absence of a survivor artefact."""
        marker = self.root / "grandchild_survived.txt"
        observation = self.runtime.call(
            "run_code", {"code": grandchild_snippet(marker), "timeout_s": 3}
        )
        # The call itself must report the honest unknown rather than a fabricated exit.
        self.assertEqual(observation.status, ObservationStatus.OUTCOME_UNKNOWN)
        self.assertEqual(observation.error_class, "TIMEOUT")
        self.assertIsNone(observation.exit_code, "a timed-out call has no known exit code")
        # Wait past the grandchild's write deadline. If it was reclaimed, it never writes.
        deadline = time.monotonic() + 13
        while time.monotonic() < deadline and not marker.exists():
            time.sleep(0.25)
        self.assertFalse(
            marker.exists(),
            "the detached grandchild survived the timeout and wrote its marker; the process "
            "tree was not reclaimed",
        )

    def test_an_ordinary_run_code_still_reports_its_real_exit_code(self):
        """The reclamation path must not swallow an ordinary result."""
        observation = self.runtime.call("run_code", {"code": "raise SystemExit(3)"})
        self.assertEqual(observation.status, ObservationStatus.FAILED)
        self.assertEqual(observation.exit_code, 3)

    def test_a_successful_run_code_still_reports_success(self):
        observation = self.runtime.call("run_code", {"code": "print('ok')"})
        self.assertEqual(observation.status, ObservationStatus.SUCCEEDED)
        self.assertEqual(observation.exit_code, 0)
        self.assertIn("ok", (observation.data or {}).get("stdout", ""))


if __name__ == "__main__":
    unittest.main()

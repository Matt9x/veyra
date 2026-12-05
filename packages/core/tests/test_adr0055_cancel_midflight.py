"""ADR-0055 increment 2 -- mid-flight cooperative cancellation.

The boundary-before half (cancel-request file -> STOPPED at a safe
boundary) is already pinned by tests.test_adr0055_cancel_surface. This
suite pins the MID-FLIGHT half: while a COMMAND child runs, the runtime
polls the operator cancel predicate and kills the tree when it fires.

The classification is the contract: a killed child MAY have landed its
effect, so the observation reads OUTCOME_UNKNOWN / CANCELLED with
SideEffectOutcome.UNKNOWN -- the honest answer, never a fabricated
"cleanly stopped" or "definitely failed". A child that finishes before
the predicate fires is unaffected (the frozen run_bounded path).
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from veritas.tools import ObservationStatus, SideEffectOutcome, ToolRuntime


class _CancelCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def _runtime(self, predicate) -> ToolRuntime:
        return ToolRuntime(self.root, allow_commands=True, cancel_predicate=predicate)


class MidFlightCancellation(_CancelCase):
    def test_run_command_cancelled_mid_flight_reads_unknown_cancelled(self):
        calls = {"n": 0}
        def predicate() -> bool:
            calls["n"] += 1
            return calls["n"] >= 3

        runtime = self._runtime(predicate)
        obs = runtime.call("run_command", {"argv": ["python", "-c", "import time; time.sleep(30)"], "timeout_s": 60})
        self.assertEqual(obs.status, ObservationStatus.OUTCOME_UNKNOWN)
        self.assertEqual(obs.error_class, "CANCELLED")
        self.assertEqual(obs.side_effect_outcome, SideEffectOutcome.UNKNOWN)

    def test_run_code_cancelled_mid_flight_reads_unknown_cancelled(self):
        calls = {"n": 0}
        def predicate() -> bool:
            calls["n"] += 1
            return calls["n"] >= 2

        runtime = self._runtime(predicate)
        obs = runtime.call("run_code", {"code": "import time; time.sleep(30)", "timeout_s": 60})
        self.assertEqual(obs.status, ObservationStatus.OUTCOME_UNKNOWN)
        self.assertEqual(obs.error_class, "CANCELLED")

    def test_a_child_that_finishes_first_is_never_cancelled(self):
        # the poll loop runs only while the child is alive, so a fast child
        # finishes before any poll can fire: the frozen result stands
        runtime = self._runtime(lambda: True)
        obs = runtime.call("run_command", {"argv": ["python", "-c", "print(7)"], "timeout_s": 30})
        self.assertEqual(obs.status, ObservationStatus.SUCCEEDED)
        self.assertEqual(obs.data["stdout"], "7\n")

    def test_a_broken_predicate_never_strands_the_child(self):
        def broken() -> bool:
            raise RuntimeError("predicate bug")

        runtime = self._runtime(broken)
        obs = runtime.call("run_command", {"argv": ["python", "-c", "print(8)"], "timeout_s": 30})
        self.assertEqual(obs.status, ObservationStatus.SUCCEEDED)

    def test_no_predicate_keeps_the_frozen_path(self):
        runtime = ToolRuntime(self.root, allow_commands=True)
        self.assertIsNone(runtime.cancel_predicate)
        obs = runtime.call("run_command", {"argv": ["python", "-c", "print(9)"], "timeout_s": 30})
        self.assertEqual(obs.status, ObservationStatus.SUCCEEDED)


if __name__ == "__main__":
    unittest.main()

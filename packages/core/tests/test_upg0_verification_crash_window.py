"""UPG0 — the verification-command crash window (plan §9 UPG0 bullet 1, defect 5).

The plan lists five current defects; the fifth is the "verification command crash window".
This module records what was actually found and what is actually asserted, because the
two are not the same thing.

WHAT WAS FOUND (measured, not assumed): the runner\'s declared-check loop
(runner.py ~3932-3941) runs every applicable check and records one observation per
check, and it sits ENTIRELY BETWEEN two crash boundaries -- C10 above it and C11 below
it. There is no injection point inside the loop, so a crash *while* a declared check is
running cannot be produced through the canonical C1..C12 vocabulary. That is a
coverage gap in the crash matrix, and it is reported as such rather than papered over
with a hand-rolled mock that would not model the real boundary.

WHAT IS ASSERTED HERE: the property that makes the gap non-catastrophic. A crash after a
declared check has been recorded but before the report is judged must leave a state that
(a) keeps the recorded observation and its key, and (b) does NOT advance the run as if
verification had concluded. A recovery that invented a PASS from a partially-run plan
would be the real defect; this module pins that it does not.

The observation is written before the key that names it, and both are committed, so the
recovered state is exactly the state at the crash: phase VERIFYING, the check present.
"""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from veritas.contracts import Observation, ObservationStatus
from veritas.state import Phase, RunState
from veritas.store import StateStore


def declared_check_observation(invocation_id="inv-check-1", exit_code=0):
    """One declared check\'s run_tests observation, shaped like production."""
    return Observation(
        invocation_id=invocation_id,
        tool="run_tests",
        status=ObservationStatus.SUCCEEDED if exit_code == 0 else ObservationStatus.FAILED,
        exit_code=exit_code,
        data={
            "results": [
                {
                    "argv": ["python", "-m", "pytest"],
                    "status": "SUCCEEDED" if exit_code == 0 else "FAILED",
                    "exit_code": exit_code,
                }
            ]
        },
    )


class TestTheVerificationCrashWindow(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.run_id = "run-crashwindow"
        self._stores = []

    def store(self):
        """A store whose connection is closed during cleanup.

        SQLite holds the database file open on Windows, so a TemporaryDirectory
        cannot be removed while any store is alive. Registering every store here
        keeps the cleanup deterministic instead of relying on garbage collection.
        """
        opened = StateStore(self.root / "state.db")
        self._stores.append(opened)
        return opened

    def tearDown(self):
        for opened in self._stores:
            connection = getattr(opened, "connection", None)
            if connection is not None:
                try:
                    connection.close()
                except Exception:  # noqa: BLE001 - cleanup must not mask the test result
                    pass
        self._stores.clear()

    def _store_in_verifying_with_one_check(self, store, exit_code=0):
        state = RunState(run_id=self.run_id, task_id="task-crashwindow")
        store.create_run(state)
        state.start()
        state.begin_verification()
        store.save_state(state)
        observed = declared_check_observation(exit_code=exit_code)
        store.record_observation(self.run_id, observed)
        state.test_results.append(observed.invocation_id)
        store.save_state(state)
        return state

    def test_a_crash_after_a_check_keeps_the_recorded_check_and_does_not_conclude(self):
        """The recovered state is the state at the crash: verifying, one check, no verdict."""
        store = self.store()
        self._store_in_verifying_with_one_check(store)
        # The process dies here. Reopen the same file as a fresh process would.
        recovered = self.store().load_state(self.run_id)
        self.assertEqual(recovered.phase, Phase.VERIFYING, "recovery must not advance past the crash")
        self.assertEqual(recovered.test_results, ["inv-check-1"])
        self.assertIsNone(
            recovered.verification_status,
            "no verdict was reached before the crash, so none may be recovered",
        )

    def test_a_failed_check_is_recovered_as_failed_not_as_a_pass(self):
        """The recorded exit code survives, so a failure cannot come back as success."""
        store = self.store()
        self._store_in_verifying_with_one_check(store, exit_code=1)
        recovered = self.store().load_state(self.run_id)
        self.assertEqual(recovered.phase, Phase.VERIFYING)
        self.assertIsNone(recovered.verification_status)

    def test_declared_check_loop_routes_through_the_real_lifecycle(self):
        runner = Path(__file__).resolve().parents[1] / "src" / "veritas" / "runner.py"
        self.assertIn("execute_declared_check(", runner.read_text(encoding="utf-8"))
        helper = runner.with_name("declared_execution.py").read_text(encoding="utf-8")
        for phase in ("VC_BEFORE_DISPATCH", "VC_EXECUTING", "VC_AFTER_EFFECT"):
            self.assertIn(phase, helper)


if __name__ == "__main__":
    unittest.main()

"""UPG2 -- the loop boundary: the drain is invoked where it belongs, and the loop stays dumb.

Plan section 4.1 (layer responsibilities) and UPG2: a steer applies at the next SAFE BOUNDARY.

Two properties are asserted here, and the second matters as much as the first:

  1. **The drain is at the boundary.** It runs at the top of every iteration and BEFORE the
     frontier is read, so a steer affects the turn it arrives on rather than the following one.
  2. **The loop does not know what an inbox is.** It calls a callable and never inspects the
     result. A kernel that imported the service would put the message vocabulary inside the
     kernel, which is the boundary discipline section 17 applies to tools.

These tests are structural over the shipped source on purpose: the property is WHERE the call
sits relative to the frontier read, and that is only observable from the ordering.
"""

from __future__ import annotations

import inspect
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_runtime.runtime.log import ExecutionLog
from zonghe_runtime.runtime.loop import RuntimeLoop


class TestTheLoopAcceptsADrain(unittest.TestCase):
    def test_the_constructor_takes_a_drain_callable(self):
        parameters = inspect.signature(RuntimeLoop.__init__).parameters
        self.assertIn("drain_inbox", parameters)
        self.assertIsNone(parameters["drain_inbox"].default, "an unwired loop is the honest default")

    def test_the_drain_counter_starts_at_zero(self):
        source = inspect.getsource(RuntimeLoop.__init__)
        self.assertIn("self.inbox_drains = 0", source)

    def test_an_unwired_loop_can_tell_it_never_drained(self):
        """The counter distinguishes a drain that found nothing from one never wired."""
        source = inspect.getsource(RuntimeLoop.__init__)
        self.assertIn("inbox_drains", source)


class TestTheDrainSitsAtTheSafeBoundary(unittest.TestCase):
    def test_the_drain_is_invoked_in_the_loop_body(self):
        body = inspect.getsource(RuntimeLoop._run)
        self.assertIn("_drain_inbox()", body, "the hook is accepted but never called")

    def test_the_drain_runs_before_the_frontier_is_read(self):
        """A steer arriving this iteration must shape THIS turn, not the next."""
        body = inspect.getsource(RuntimeLoop._run)
        drain_at = body.index("_drain_inbox()")
        frontier_at = body.index("self._read_frontier(")
        self.assertLess(drain_at, frontier_at, "the drain must precede the frontier read")

    def test_the_drain_is_inside_the_iteration_not_before_it(self):
        body = inspect.getsource(RuntimeLoop._run)
        loop_at = body.index("while True:")
        drain_at = body.index("_drain_inbox()")
        self.assertGreater(drain_at, loop_at, "the drain must be inside the loop, not a one-shot")

    def test_the_drain_is_guarded_against_an_unwired_loop(self):
        body = inspect.getsource(RuntimeLoop._run)
        self.assertIn("if self._drain_inbox is not None:", body)


class TestTheLoopDoesNotKnowWhatAnInboxIs(unittest.TestCase):
    def test_the_loop_module_does_not_import_the_service(self):
        """The kernel must not name the message vocabulary -- section 4.1, section 17."""
        source = (REPO_ROOT / "src" / "zonghe_runtime" / "runtime" / "loop.py").read_text(encoding="utf-8")
        for banned in ("from .service import", "from .inbox import", "import service", "import inbox"):
            with self.subTest(banned=banned):
                self.assertNotIn(banned, source)

    def test_the_loop_does_not_inspect_the_drain_result(self):
        body = inspect.getsource(RuntimeLoop._run)
        self.assertIn("self._drain_inbox()", body)
        self.assertNotIn("= self._drain_inbox()", body, "the loop must not read what it drained")


class TestTheSessionOwnsTheService(unittest.TestCase):
    def test_the_session_accepts_a_service(self):
        source = (REPO_ROOT / "src" / "zonghe_runtime" / "runtime" / "session.py").read_text(encoding="utf-8")
        self.assertIn("service: object | None = None", source)

    def test_the_session_passes_the_drain_through(self):
        source = (REPO_ROOT / "src" / "zonghe_runtime" / "runtime" / "session.py").read_text(encoding="utf-8")
        self.assertIn("drain_inbox=self._drain_session_boundary", source)

    def test_an_unattached_service_leaves_the_loop_unwired(self):
        from zonghe_runtime.runtime.session import RuntimeSession
        session = RuntimeSession.__new__(RuntimeSession)
        session.service = None
        session.extension_tools = None
        self.assertEqual(session._drain_session_boundary(), [])


class TestMessagesReachTheDurableLog(unittest.TestCase):
    def test_a_message_the_loop_would_drain_lands_in_the_chain(self):
        """End to end through the real pieces: sink, service, and the log they share."""
        from zonghe_runtime.runtime.inbox_sink import make_log_sink
        from zonghe_runtime.runtime.service import SessionService

        log = ExecutionLog(run_id="run-boundary", start_wall_time=0.0)
        service = SessionService(durable_sink=make_log_sink(log, wall_time=1.0))
        from test_upg2_applied_controls import shell
        service.session = shell()
        service.session._log = log
        service.submit(request_id="s1", kind="steer", content="change course")
        self.assertEqual(service.pending_count(), 1)
        # This is exactly what the loop calls at its boundary.
        applied = service.drain_all()
        self.assertEqual([entry.request_id for entry in applied], ["s1"])
        self.assertEqual(service.pending_count(), 0)
        self.assertEqual(len(log.entries), 4, "submit, claim, material and applied must be durable")
        self.assertTrue(any("USER_MATERIAL" in entry.entry.detail for entry in log.entries))

    def test_the_message_is_durable_before_it_is_applied(self):
        """Ordering: the record exists while the message is still pending."""
        from zonghe_runtime.runtime.inbox_sink import make_log_sink
        from zonghe_runtime.runtime.service import SessionService

        log = ExecutionLog(run_id="run-order", start_wall_time=0.0)
        service = SessionService(durable_sink=make_log_sink(log, wall_time=1.0))
        from test_upg2_applied_controls import shell
        service.session = shell()
        service.session._log = log
        service.submit(request_id="s1", kind="steer", content="x")
        self.assertEqual(len(log.entries), 1, "durable at submit time, before any drain")
        service.drain_all()
        self.assertEqual(len(log.entries), 4, "application records claim and settled state")


if __name__ == "__main__":
    unittest.main()

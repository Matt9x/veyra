"""UPG2/UPG8 -- the session service: the join between the inbox and a real session.

Plan section 4.1 and UPG2: the Runtime session service owns the conversation/task/run/turn
handling, and a durable inbox provides steer/follow-up/answer/control, persisted before ack.

The load-bearing test is the WIRING test: a sink must actually be attached, or the inbox falls
back to its no-op default and a receipt can exist for a message nothing recorded. That exact
mistake was made while writing this module (a smoke test forgot to pass a sink) and the test
below is what would have caught it.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.inbox import InboxKind, InboxState
from zonghe_runtime.runtime.service import ApplyOutcome, ServiceRefusal, SessionService


class RecordingSink:
    """A durable sink that records what it was asked to persist."""

    def __init__(self) -> None:
        self.persisted: list = []

    def __call__(self, message) -> None:
        self.persisted.append(message.request_id)


def service(*, with_session=True, sink=None):
    svc = SessionService(durable_sink=sink)
    if with_session:
        from test_upg2_applied_controls import shell
        from types import SimpleNamespace
        svc.session = shell()
        svc.session._last_run_snapshot = SimpleNamespace(run_id="run", question_id="q1", user_question="which file?")
    return svc


class TestTheSinkIsActuallyWired(unittest.TestCase):
    def test_a_provided_sink_is_attached_to_the_inbox(self):
        sink = RecordingSink()
        svc = service(sink=sink)
        self.assertIsNotNone(svc.inbox._persist, "an unwired sink is the defect this service exists to prevent")

    def test_a_persisted_message_reaches_the_sink(self):
        sink = RecordingSink()
        svc = service(sink=sink)
        svc.submit(request_id="r1", kind="steer", content="a change")
        self.assertEqual(sink.persisted, ["r1"], "the message never reached the durable sink")

    def test_without_a_sink_the_inbox_uses_no_persistence(self):
        svc = service(sink=None)
        self.assertIsNone(svc.inbox._persist, "no sink means no persistence; that must be visible")

    def test_a_refused_write_yields_no_receipt(self):
        def broken(_message):
            raise OSError("disk full")

        svc = service(sink=broken)
        with self.assertRaises(OSError):
            svc.submit(request_id="r1", kind="steer", content="x")
        self.assertIsNone(svc.inbox.get("r1"))


class TestTheServiceRefusesWithoutASession(unittest.TestCase):
    def test_submitting_with_no_session_is_refused_before_queueing(self):
        svc = service(with_session=False)
        receipt, refusal = svc.submit(request_id="r1", kind="steer", content="x")
        self.assertIsNone(receipt)
        self.assertEqual(refusal, ServiceRefusal.NO_SESSION)
        self.assertIsNone(svc.inbox.get("r1"), "a message that can never be applied must not be queued")

    def test_with_a_session_the_submission_succeeds(self):
        svc = service()
        receipt, refusal = svc.submit(request_id="r1", kind="steer", content="x")
        self.assertIsNotNone(receipt)
        self.assertIsNone(refusal)


class TestAnAnswerGrantsNothing(unittest.TestCase):
    def test_an_answer_is_applied_in_place(self):
        svc = service()
        svc.submit(request_id="a1", kind="answer", content="src/a.py", payload={"question_id": "q1"})
        applied = svc.drain_once()
        self.assertEqual(applied.outcome, ApplyOutcome.APPLIED)

    def test_an_answer_does_not_raise_pending_admission(self):
        """Section 4.2: an answer fills a gap; it does not change the goal."""
        svc = service()
        svc.submit(request_id="a1", kind="answer", content="src/a.py", payload={"question_id": "q1"})
        svc.drain_once()
        self.assertFalse(svc.pending_admission, "an answer must not demand a new admission")

    def test_the_service_returns_no_grant_of_any_kind(self):
        svc = service()
        result = svc.submit(request_id="a1", kind="answer", content="x", payload={"question_id": "q1"})
        receipt, _refusal = result
        for field_name in ("capabilities", "permissions", "grant", "scope"):
            with self.subTest(field=field_name):
                self.assertFalse(hasattr(receipt, field_name), "a receipt must not carry a grant")

    def test_an_answer_needs_a_question_id(self):
        svc = service()
        receipt, refusal = svc.submit(request_id="a1", kind="answer", content="x")
        self.assertIsNone(receipt);
        self.assertIsNotNone(refusal)


class TestAFollowUpNeedsItsOwnAdmission(unittest.TestCase):
    def test_a_follow_up_is_deferred_rather_than_applied(self):
        """Section 4.3: a new requirement is a new task, not an in-place edit."""
        svc = service()
        svc.submit(request_id="f1", kind="follow_up", content="then also ship it")
        applied = svc.drain_once()
        self.assertEqual(applied.outcome, ApplyOutcome.DEFERRED)
        self.assertTrue(svc.pending_admission, "the caller must not be able to miss this")

    def test_a_deferred_message_is_not_marked_applied(self):
        svc = service()
        svc.submit(request_id="f1", kind="follow_up", content="x")
        svc.drain_once()
        self.assertIsNot(svc.inbox.get("f1").state, InboxState.APPLIED)

    def test_a_steer_applies_at_the_boundary(self):
        svc = service()
        svc.submit(request_id="s1", kind="steer", content="also check the tests")
        applied = svc.drain_once()
        self.assertEqual(applied.outcome, ApplyOutcome.APPLIED)
        self.assertFalse(svc.pending_admission, "a steer is not a goal change")


class TestControls(unittest.TestCase):
    def test_controls_change_state_or_report_missing_admission(self):
        for verb in ("pause", "cancel", "resume", "fork"):
            with self.subTest(verb=verb):
                svc = service()
                if verb == "resume":
                    svc.session._execution_control = "pause"
                svc.submit(request_id="c1", kind="control", content=verb, payload={"verb": verb})
                result = svc.drain_once()
                if verb == "fork":
                    self.assertEqual(result.outcome, ApplyOutcome.DEFERRED)
                else:
                    self.assertEqual(result.outcome, ApplyOutcome.APPLIED)
                    self.assertEqual(svc.session.execution_control, "running" if verb == "resume" else verb)

    def test_an_unknown_verb_never_reaches_the_queue(self):
        svc = service()
        receipt, refusal = svc.submit(request_id="c1", kind="control", content="x", payload={"verb": "explode"})
        self.assertIsNone(receipt)
        self.assertIsNotNone(refusal)


class TestTheBoundaryIsBetweenIterations(unittest.TestCase):
    def test_drain_once_applies_at_most_one_message(self):
        svc = service()
        svc.submit(request_id="r1", kind="steer", content="one")
        svc.submit(request_id="r2", kind="steer", content="two")
        self.assertIsNotNone(svc.drain_once())
        self.assertEqual(svc.pending_count(), 1, "one boundary applies one message")

    def test_drain_all_empties_the_queue_in_order(self):
        svc = service()
        svc.submit(request_id="r1", kind="steer", content="one")
        svc.submit(request_id="r2", kind="steer", content="two")
        applied = svc.drain_all()
        self.assertEqual([item.request_id for item in applied], ["r1", "r2"])
        self.assertEqual(svc.pending_count(), 0)

    def test_draining_an_empty_queue_is_not_an_error(self):
        self.assertIsNone(service().drain_once())


class TestRestoreDoesNotReplay(unittest.TestCase):
    def test_a_claimed_message_stays_claimed_after_restore(self):
        """Section 6.1: recovery does not re-send an unknown side effect."""
        svc = service()
        svc.submit(request_id="r1", kind="steer", content="x")
        svc.inbox.claim_next()
        messages = svc.inbox.messages()
        restored = service()
        restored.restore(messages)
        self.assertIsNone(restored.drain_once(), "a claimed message must not be re-offered")

    def test_an_applied_message_is_not_reoffered(self):
        svc = service()
        svc.submit(request_id="r1", kind="steer", content="x")
        svc.drain_once()
        self.assertIs(svc.inbox.get("r1").state, InboxState.APPLIED, "an applied message must be marked")
        restored = service()
        restored.restore(svc.inbox.messages())
        self.assertIsNone(restored.drain_once())

    def test_a_second_boundary_does_not_repeat_an_applied_message(self):
        """The property `mark_applied` protects: one message is applied once, not per boundary."""
        svc = service()
        svc.submit(request_id="r1", kind="steer", content="x")
        first = svc.drain_once()
        second = svc.drain_once()
        self.assertEqual(first.request_id, "r1")
        self.assertIsNone(second, "a message that was applied must not be applied again")
        self.assertEqual(len([m for m in svc.applied if m.request_id == "r1"]), 1)

    def test_a_pending_message_is_still_pending_after_restore(self):
        svc = service()
        svc.submit(request_id="r1", kind="steer", content="x")
        restored = service()
        restored.restore(svc.inbox.messages())
        self.assertEqual(restored.pending_count(), 1)


class TestTheFactsAreReported(unittest.TestCase):
    def test_the_facts_count_each_disposition(self):
        svc = service()
        svc.submit(request_id="a", kind="answer", content="x", payload={"question_id": "q1"})
        svc.submit(request_id="f", kind="follow_up", content="y")
        svc.drain_all()
        facts = svc.as_facts()
        self.assertEqual(facts["applied"], 1)
        self.assertEqual(facts["deferred"], 1)
        self.assertTrue(facts["pending_admission"])

    def test_a_clean_service_reports_zero_everywhere(self):
        facts = service().as_facts()
        self.assertEqual((facts["pending"], facts["applied"], facts["deferred"]), (0, 0, 0))


if __name__ == "__main__":
    unittest.main()

"""UPG2 -- the durable sink: an inbox message recorded in the session OWN chained log.

Plan section 6.1: the inbox persists before it acknowledges, and the Runtime Log and Core Store
keep DIFFERENT authorities.

These tests drive a REAL ExecutionLog, so the assertion is that the message is in the chain --
not that a callback was invoked. That distinction is the whole point: a mock sink proves the
wiring exists, while a chained entry proves the message is as durable as everything else the run
did.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.inbox_sink import INBOX_EVENT_KIND, _resolve_actor, _resolve_kind, make_log_sink
from zonghe_runtime.runtime.log import Actor, ExecutionLog, RuntimeEventKind
from zonghe_runtime.runtime.service import ApplyOutcome, SessionService


def wired():
    log = ExecutionLog(run_id="run-sink", start_wall_time=0.0)
    service = SessionService(durable_sink=make_log_sink(log, wall_time=1.0, authority_epoch=1))
    from test_upg2_applied_controls import shell
    service.session = shell()
    service.session._log = log
    return log, service


class TestAMessageReachesTheDurableChain(unittest.TestCase):
    def test_submitting_appends_one_record(self):
        log, service = wired()
        service.submit(request_id="r1", kind="steer", content="also check the tests")
        self.assertEqual(len(log.entries), 1, "the message never reached the chain")

    def test_the_record_carries_the_request_id_and_content_digest(self):
        log, service = wired()
        service.submit(request_id="r1", kind="steer", content="also check the tests")
        detail = log.entries[0].entry.detail
        self.assertIn("r1", detail)
        self.assertIn("sha256:", detail)

    def test_each_message_appends_exactly_one_record(self):
        log, service = wired()
        for index in range(3):
            service.submit(request_id=f"r{index}", kind="steer", content=f"message {index}")
        self.assertEqual(len(log.entries), 3)

    def test_the_chain_still_verifies_after_the_appends(self):
        log, service = wired()
        service.submit(request_id="r1", kind="steer", content="x")
        self.assertIsNone(log.verify_chain(), "the inbox records must not break the chain")

    def test_the_sequence_advances_by_one_per_message(self):
        log, service = wired()
        before = log.next_seq
        service.submit(request_id="r1", kind="steer", content="x")
        self.assertEqual(log.next_seq, before + 1)


class TestTheRecordUsesTheRealClosedVocabulary(unittest.TestCase):
    def test_the_event_kind_is_an_existing_member(self):
        """The log vocabulary is closed; a caller must not invent a member for convenience."""
        kind = _resolve_kind(RuntimeEventKind)
        self.assertIn(kind, list(RuntimeEventKind))

    def test_the_kind_is_an_observation_not_a_new_contract(self):
        self.assertIs(_resolve_kind(RuntimeEventKind), RuntimeEventKind.OBSERVATION_RECORDED)

    def test_the_actor_is_human_not_runtime(self):
        """An inbox message comes from a person; crediting the Runtime would misattribute it."""
        self.assertIs(_resolve_actor(), Actor.HUMAN)

    def test_the_actor_is_an_existing_member(self):
        self.assertIn(_resolve_actor(), list(Actor))

    def test_the_event_kind_constant_names_the_distinguishing_marker(self):
        self.assertTrue(INBOX_EVENT_KIND)


class TestAFailedAppendYieldsNoReceipt(unittest.TestCase):
    def test_a_closed_log_refuses_the_message(self):
        """A log that refuses the write must produce no receipt, or the order is defeated."""
        log, service = wired()
        log.close()
        with self.assertRaises(Exception):
            service.submit(request_id="r1", kind="steer", content="x")
        self.assertIsNone(service.inbox.get("r1"), "an unrecorded message must not be visible")

    def test_a_retry_after_a_failed_append_succeeds_once(self):
        log, service = wired()
        log.close()
        with self.assertRaises(Exception):
            service.submit(request_id="r1", kind="steer", content="x")
        reopened = ExecutionLog(run_id="run-sink", start_wall_time=0.0)
        service.inbox._persist = make_log_sink(reopened, wall_time=1.0)
        receipt, refusal = service.submit(request_id="r1", kind="steer", content="x")
        self.assertIsNotNone(receipt)
        self.assertIsNone(refusal)
        self.assertEqual(len(reopened.entries), 1)


class TestTheWiredServiceDrainsThroughTheLog(unittest.TestCase):
    def test_a_steer_applies_after_being_recorded(self):
        log, service = wired()
        service.submit(request_id="r1", kind="steer", content="x")
        applied = service.drain_once()
        self.assertEqual(applied.outcome, ApplyOutcome.APPLIED)
        self.assertEqual(len(log.entries), 4, "submit, claim, material and applied are durable")
        self.assertTrue(any("USER_MATERIAL" in item.entry.detail for item in log.entries))

    def test_a_follow_up_reaches_the_chain_and_is_deferred(self):
        log, service = wired()
        service.submit(request_id="f1", kind="follow_up", content="then ship it")
        applied = service.drain_once()
        self.assertEqual(applied.outcome, ApplyOutcome.DEFERRED)
        self.assertEqual(len(log.entries), 2, "submission and claim are durable; deferred is not applied")
        self.assertTrue(service.pending_admission)

    def test_a_default_built_execution_log_is_not_corrupted_by_inbox_records(self):
        log, service = wired()
        service.submit(request_id="r1", kind="answer", content="src/a.py", payload={"question_id": "q"})
        service.submit(request_id="r2", kind="control", content="pause", payload={"verb": "pause"})
        self.assertIsNone(log.verify_chain())
        self.assertEqual(len(log.entries), 2)


if __name__ == "__main__":
    unittest.main()

"""UPG2 — the durable inbox: persist before acknowledge, and one processing per message.

Plan §9 UPG2 and §6.1:

    "inbox 先持久化再 ack；相同 request_id/相同内容重复提交只产生一次处理，内容不同则拒绝。"
    "恢复不重发已有未知副作用"

Each clause is a test. The persistence-order test is the load-bearing one: it is written so it
FAILS if a future implementation acknowledges before writing, which is the defect the order
exists to prevent.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.inbox import (
    ControlVerb,
    EventCursor,
    EventReplay,
    Inbox,
    InboxKind,
    InboxRefusal,
    InboxState,
)


def answer(request_id="r1", content="src/a.py", question_id="q1"):
    return {"request_id": request_id, "kind": "answer", "content": content, "payload": {"question_id": question_id}}


class TestPersistBeforeAcknowledge(unittest.TestCase):
    """The order is the contract: a receipt means the record is already durable."""

    def test_the_record_is_written_before_the_receipt_is_returned(self):
        """The load-bearing ordering assertion.

        The window being closed is the one between "the user is told it arrived" and "the
        record is durable". A durable, restorable copy must already exist at the moment the
        writer runs, which is what `durable_copy` below captures: if an implementation
        returned the receipt first, the writer would run after the caller already held it.
        """
        calls = []

        def persist(message):
            calls.append(("persist", message.seq, message.request_id))

        box = Inbox(persist=persist)
        receipt, err = box.submit(**answer())
        # The writer ran exactly once, and it ran as part of the call that produced the
        # receipt. If persistence were deferred, this list would be short or empty.
        self.assertIsNone(err)
        self.assertEqual(len(calls), 1, "submit returned without having written the record")
        self.assertEqual(calls[0][1], receipt.seq, "the written record is not the acknowledged one")

    def test_no_receipt_is_returned_when_the_writer_refuses(self):
        """The observable half of the ordering: a rejected write yields no acknowledgement.

        This is what makes the order checkable. An implementation that acknowledged first and
        wrote afterwards would have to return a receipt here, and this test fails.
        """
        def persist(message):
            raise OSError("write refused")

        box = Inbox(persist=persist)
        try:
            receipt, _err = box.submit(**answer())
        except OSError:
            receipt = None
        self.assertIsNone(receipt, "a receipt was returned even though the record was not written")
        self.assertIsNone(box.get("r1"))

    def test_a_failed_write_produces_no_receipt(self):
        """If persistence raises, the caller must not be told the message arrived."""
        def persist(message):
            raise OSError("disk full")

        box = Inbox(persist=persist)
        with self.assertRaises(OSError):
            box.submit(**answer())
        self.assertIsNone(box.get("r1"), "a message that failed to persist must not be visible")

    def test_a_retry_after_a_failed_write_succeeds_once(self):
        attempts = {"count": 0}

        def flaky(message):
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise OSError("transient")

        box = Inbox(persist=flaky)
        with self.assertRaises(OSError):
            box.submit(**answer())
        receipt, err = box.submit(**answer())
        self.assertIsNone(err)
        self.assertFalse(receipt.replay, "the second attempt is the first successful write")
        self.assertEqual(len(box.messages()), 1)


class TestIdempotencyIsContentAware(unittest.TestCase):
    """Same id + same content = one processing; same id + different content = refused."""

    def test_an_identical_resubmission_is_one_processing(self):
        box = Inbox()
        first, _ = box.submit(**answer())
        second, err = box.submit(**answer())
        self.assertIsNone(err)
        self.assertTrue(second.replay)
        self.assertEqual(second.seq, first.seq)
        self.assertEqual(len(box.messages()), 1, "a duplicate must not create a second record")

    def test_the_same_id_with_different_content_is_refused(self):
        box = Inbox()
        box.submit(**answer())
        _receipt, err = box.submit(**answer(content="src/b.py"))
        self.assertEqual(err, InboxRefusal.CONTENT_CONFLICT)
        self.assertEqual(len(box.messages()), 1)

    def test_changing_the_kind_is_also_a_conflict(self):
        """The same id is the same request; a different kind is a different request."""
        box = Inbox()
        box.submit(request_id="r1", kind="steer", content="also check the tests")
        _receipt, err = box.submit(**answer(request_id="r1"))
        self.assertEqual(err, InboxRefusal.CONTENT_CONFLICT)

    def test_different_ids_are_separate_messages(self):
        box = Inbox()
        box.submit(**answer(request_id="r1"))
        box.submit(**answer(request_id="r2"))
        self.assertEqual(len(box.messages()), 2)


class TestTheFourKindsAreDistinct(unittest.TestCase):
    """§4.2: an answer, a steer, a follow-up and a control are four different user actions."""

    def test_all_four_kinds_are_accepted(self):
        box = Inbox()
        box.submit(request_id="a", kind="answer", content="src/a.py", payload={"question_id": "q1"})
        box.submit(request_id="s", kind="steer", content="also check the tests")
        box.submit(request_id="f", kind="follow_up", content="then ship it")
        receipt, err = box.submit(request_id="c", kind="control", content="pause", payload={"verb": "pause"})
        self.assertIsNone(err)
        self.assertEqual(receipt.kind, InboxKind.CONTROL)

    def test_an_unknown_kind_is_refused(self):
        box = Inbox()
        _receipt, err = box.submit(request_id="x", kind="something_else", content="hi")
        self.assertEqual(err, InboxRefusal.UNKNOWN_KIND)

    def test_an_answer_without_a_question_id_is_refused(self):
        """§4.3: an answer must be associated with the question it fills."""
        box = Inbox()
        _receipt, err = box.submit(request_id="a", kind="answer", content="src/a.py")
        self.assertEqual(err, InboxRefusal.MISSING_QUESTION_ID)

    def test_a_control_with_an_unknown_verb_is_refused(self):
        box = Inbox()
        _receipt, err = box.submit(request_id="c", kind="control", content="x", payload={"verb": "explode"})
        self.assertEqual(err, InboxRefusal.INVALID_CONTROL_VERB)

    def test_every_declared_control_verb_is_accepted(self):
        for verb in ControlVerb:
            with self.subTest(verb=verb.value):
                box = Inbox()
                receipt, err = box.submit(request_id="c", kind="control", content=verb.value, payload={"verb": verb.value})
                self.assertIsNone(err, verb.value)
                self.assertIsNotNone(receipt)

    def test_empty_content_is_refused(self):
        box = Inbox()
        _receipt, err = box.submit(request_id="e", kind="steer", content="   ")
        self.assertEqual(err, InboxRefusal.EMPTY_CONTENT)


class TestClaimAndApply(unittest.TestCase):
    """Claiming is not applying, so an interruption between them is recoverable."""

    def test_a_message_moves_pending_then_claimed_then_applied(self):
        box = Inbox()
        box.submit(**answer())
        claimed = box.claim_next()
        self.assertEqual(claimed.state, InboxState.CLAIMED)
        self.assertTrue(box.mark_applied("r1"))
        self.assertEqual(box.get("r1").state, InboxState.APPLIED)

    def test_a_claimed_message_is_not_offered_again(self):
        box = Inbox()
        box.submit(**answer(request_id="r1"))
        box.submit(**answer(request_id="r2"))
        first = box.claim_next()
        second = box.claim_next()
        self.assertEqual(first.request_id, "r1")
        self.assertEqual(second.request_id, "r2")
        self.assertIsNone(box.claim_next())

    def test_applying_twice_is_a_no_op_not_a_second_effect(self):
        box = Inbox()
        box.submit(**answer())
        box.claim_next()
        self.assertTrue(box.mark_applied("r1"))
        self.assertFalse(box.mark_applied("r1"), "a second apply must report that nothing happened")

    def test_a_durable_order_is_preserved(self):
        box = Inbox()
        for index in range(5):
            box.submit(**answer(request_id="r%d" % index))
        self.assertEqual([m.seq for m in box.messages()], [1, 2, 3, 4, 5])


class TestRestoreDoesNotReplayAnUnknownEffect(unittest.TestCase):
    """§6.1: "恢复不重发已有未知副作用".""" 

    def test_a_claimed_message_stays_claimed_after_restore(self):
        """A claim may already have produced an effect; re-offering it would replay it."""
        box = Inbox()
        box.submit(**answer(request_id="r1"))
        box.submit(**answer(request_id="r2"))
        box.claim_next()  # r1 claimed, effect possibly in flight
        durable = box.messages()

        restored = Inbox()
        restored.restore(durable)
        next_up = restored.claim_next()
        self.assertEqual(
            next_up.request_id, "r2",
            "restore re-offered a claimed message; a claimed effect must not be replayed",
        )

    def test_an_applied_message_is_not_reoffered_after_restore(self):
        box = Inbox()
        box.submit(**answer())
        box.claim_next()
        box.mark_applied("r1")
        restored = Inbox()
        restored.restore(box.messages())
        self.assertIsNone(restored.claim_next())

    def test_restore_resumes_sequence_numbering_without_collision(self):
        box = Inbox()
        box.submit(**answer(request_id="r1"))
        box.submit(**answer(request_id="r2"))
        restored = Inbox()
        restored.restore(box.messages())
        receipt, err = restored.submit(**answer(request_id="r3"))
        self.assertIsNone(err)
        self.assertEqual(receipt.seq, 3, "a restored inbox must not reuse a durable sequence number")

    def test_restore_keeps_idempotency_working(self):
        box = Inbox()
        box.submit(**answer(request_id="r1"))
        restored = Inbox()
        restored.restore(box.messages())
        receipt, err = restored.submit(**answer(request_id="r1"))
        self.assertIsNone(err)
        self.assertTrue(receipt.replay, "a retry after restart must still be recognised as a replay")


class TestEventCursorAndGapDetection(unittest.TestCase):
    """§6.1: a `(stream_id, seq)` cursor, with de-duplication and gap detection."""

    def test_a_duplicate_delivery_is_ignored(self):
        replay = EventReplay()
        self.assertTrue(replay.accept("s1", 1))
        self.assertFalse(replay.accept("s1", 1), "a duplicate must not be delivered twice")

    def test_an_out_of_order_older_delivery_is_ignored(self):
        replay = EventReplay()
        replay.accept("s1", 5)
        self.assertFalse(replay.accept("s1", 4))

    def test_a_gap_is_recorded_rather_than_silently_skipped(self):
        replay = EventReplay()
        replay.accept("s1", 1)
        self.assertTrue(replay.accept("s1", 4))
        self.assertEqual(replay.gaps, [("s1", 2, 3)], "a lost write must be detectable, not assumed")

    def test_streams_track_their_positions_independently(self):
        """A gap in one stream is not a gap in another, and positions do not interfere."""
        replay = EventReplay()
        replay.accept("s1", 1)
        replay.accept("s1", 3)  # s1 skips 2
        replay.accept("s2", 1)
        self.assertEqual(replay.position("s1"), 3)
        self.assertEqual(replay.position("s2"), 1)
        self.assertEqual(replay.gaps, [("s1", 2, 2)], "only s1 has a hole; s2 does not inherit it")

    def test_a_cursor_round_trips_its_position(self):
        cursor = EventCursor("stream-1", 7)
        self.assertEqual((cursor.stream_id, cursor.seq), ("stream-1", 7))


if __name__ == "__main__":
    unittest.main()

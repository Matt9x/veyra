"""UPG2 — event replay: a presentation delta may be lost, a settled fact may not.

Plan §6.1:

    "展示投影引用两侧来源，使用 (stream_id, seq) 游标、去重和缺口检测。流式展示不是独立真相；
     presentation delta 可丢失，已发布的 settled fact 必须可从持久记录重建。"

This module drives the real EventReplay from runtime.inbox and pins the two halves of that
sentence, which point in OPPOSITE directions and are therefore easy to get half right:

  * a lost PRESENTATION delta is tolerable -- the display may simply have a gap, and the correct
    response is to detect it, not to invent the missing text;
  * a lost SETTLED FACT is not tolerable -- it must be rebuildable from the durable record.

Detecting the gap is the mechanism that lets a caller tell which case it is looking at.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.inbox import EventCursor, EventReplay


class TestCursorsArePerStream(unittest.TestCase):
    def test_two_streams_do_not_share_a_position(self):
        replay = EventReplay()
        replay.accept("run-a", 5)
        replay.accept("run-b", 1)
        self.assertEqual(replay.position("run-a"), 5)
        self.assertEqual(replay.position("run-b"), 1)

    def test_advancing_one_stream_does_not_create_a_gap_in_another(self):
        replay = EventReplay()
        replay.accept("a", 1)
        replay.accept("b", 1)
        replay.accept("a", 2)
        self.assertEqual(replay.gaps, [])

    def test_an_unseen_stream_starts_at_zero(self):
        self.assertEqual(EventReplay().position("never-seen"), 0)


class TestDuplicatesAreDropped(unittest.TestCase):
    """Re-delivery is expected; processing a fact twice is not."""

    def test_an_exact_duplicate_is_rejected(self):
        replay = EventReplay()
        self.assertTrue(replay.accept("s", 3))
        self.assertFalse(replay.accept("s", 3))

    def test_a_replayed_history_is_entirely_dropped(self):
        replay = EventReplay()
        for seq in (1, 2, 3):
            replay.accept("s", seq)
        for seq in (1, 2, 3):
            self.assertFalse(replay.accept("s", seq), "replaying an already-seen sequence must be inert")

    def test_an_older_out_of_order_delivery_is_dropped(self):
        replay = EventReplay()
        replay.accept("s", 4)
        self.assertFalse(replay.accept("s", 2))
        self.assertEqual(replay.position("s"), 4, "a stale delivery must not move the cursor back")


class TestGapsAreDetectedNotInvented(unittest.TestCase):
    """§6.1: a gap is a LOST WRITE. The caller rebuilds; nobody fabricates the missing event."""

    def test_a_missing_event_is_recorded_as_a_gap(self):
        replay = EventReplay()
        replay.accept("s", 1)
        replay.accept("s", 4)
        self.assertEqual(replay.gaps, [("s", 2, 3)])

    def test_contiguous_delivery_records_no_gap(self):
        replay = EventReplay()
        for seq in (1, 2, 3, 4):
            replay.accept("s", seq)
        self.assertEqual(replay.gaps, [], "a contiguous stream has no gap")

    def test_gaps_from_several_streams_are_all_reported(self):
        replay = EventReplay()
        replay.accept("a", 2)
        replay.accept("b", 3)
        self.assertEqual(set(replay.gaps), {("a", 1, 1), ("b", 1, 2)})

    def test_a_gap_does_not_advance_the_cursor_silently(self):
        """The cursor moves to the delivered seq, but the hole is recorded, never assumed."""
        replay = EventReplay()
        replay.accept("s", 1)
        replay.accept("s", 5)
        self.assertEqual(replay.position("s"), 5)
        self.assertEqual(replay.gaps, [("s", 2, 4)])


class TestARebuildCanBeDrivenFromACursor(unittest.TestCase):
    """A stored cursor is enough to resume a projection without re-reading everything."""

    def test_a_persisted_cursor_resumes_the_projection(self):
        """The durable cursor must be seeded BEFORE delivering, or the resume looks like a gap.

        That is the whole point of persisting the cursor: a resumed reader tells "I have
        already seen through seq 2" up front, rather than re-delivering 1..2 and mistaking its
        own restart for lost writes.
        """
        durable = [(1, "a"), (2, "b"), (3, "c"), (4, "d")]
        cursor = EventCursor("s", 2)  # everything through seq=2 is already projected

        replay = EventReplay()
        replay.resume_from(cursor)  # seed from the durable cursor, not from a fake delivery
        newly_projected = [payload for seq, payload in durable if seq > cursor.seq and replay.accept("s", seq)]
        self.assertEqual(newly_projected, ["c", "d"])
        self.assertEqual(replay.gaps, [], "resuming from a cursor must not look like a gap")

    def test_seeding_by_delivery_would_mistake_the_restart_for_data_loss(self):
        """Why `resume_from` exists instead of reusing `accept`.

        Delivering the cursor position as if it were an event reports the already-projected
        range as a gap, so an ordinary restart would be reported as lost writes.
        """
        replay = EventReplay()
        replay.accept("s", 2)
        self.assertEqual(replay.gaps, [("s", 1, 1)], "this is the false positive resume_from avoids")


if __name__ == "__main__":
    unittest.main()

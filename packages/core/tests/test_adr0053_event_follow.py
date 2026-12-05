"""ADR-0053 G1 -- the pull-based follow contract on ``events.sequence``.

Zonghe already had an append-only event log and a *materialised* reader
(``events()`` / ``typed_events()``); what it lacked was the other half of following, so
a caller could only re-read everything. ``StateStore.follow`` adds that half. It is not
a new channel: the cursor is the sequence number the table already assigns.

Two properties of THIS database are load-bearing, and both were measured rather than
assumed (``outputs/G1-PULL-CONTRACT-DECISION-2026-10-09.md``):

  1. **``sequence`` is not dense.** ``AUTOINCREMENT`` never reuses an id, so deleting the
     last row and inserting again really produces ``[1, 2, 4]``. A follower that copied the
     dense-log assumption (``next == last + 1``) would report a hole where the log has
     none, and could stop early. Several tests below therefore assert the *absence* of a
     density assumption: a missing event is a bug, a **skipped id** is not.

  2. **An open read transaction blocks the single writer.** Under ``journal_mode=delete``,
     a reader holding ``BEGIN`` makes the writer fail with "database is locked". A pull
     follower must never be able to stall the writer, so ``follow`` holds no transaction.
     ``TheShortReadDiscipline`` proves this against a real second connection.

Contrast, deliberately drawn twice: ``follow`` fails loudly on an unknown run (a missing
run and an empty run are different facts), and returns an empty page on a known run with
nothing new, keeping the caller's cursor so polling does not rewind it to 0.
"""

from __future__ import annotations

import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from veritas.state import RunState  # noqa: E402
from veritas.store import FollowPage, StateStore  # noqa: E402

RUN = "run-g1"
TASK = "task-g1"


def _append(store: StateStore, marker: str) -> None:
    """Append through a real product write path, so the row is one the product writes.

    ``record_request_header`` is used because it takes a plain dict and so does not bind
    this test to any event payload schema -- the property under test is the ordering and
    delivery of rows, not any particular event vocabulary.
    """
    store.record_request_header(RUN, {"marker": marker}, {})


def _sequences(store: StateStore, *, after_sequence: int = -1, limit: int = 500) -> list[int]:
    return [
        int(event["sequence"])
        for event in store.follow(RUN, after_sequence=after_sequence, limit=limit).events
    ]


def _drain(store: StateStore, *, limit: int) -> list[int]:
    """Drain the run with a paging loop: the only loop the contract promises to work."""
    sequences: list[int] = []
    cursor = -1
    guard = 0
    while True:
        page = store.follow(RUN, after_sequence=cursor, limit=limit)
        sequences.extend(int(event["sequence"]) for event in page.events)
        cursor = page.cursor
        guard += 1
        if guard > 10_000:
            raise AssertionError("paging did not terminate: has_more never became False")
        if not page.has_more:
            return sequences


def _delete_middle(store: StateStore, sequence: int) -> None:
    """Delete a row that is NOT the last one, leaving a hole in the middle of the log.

    This is a different animal from a tail hole, and the distinction is the whole point:
    the original tail-hole test could not catch a ``next == last + 1`` implementation,
    because a hole before the first page leaves ``expected`` still aligned. A middle hole
    puts the gap *inside* the range the follower pages over, which is where a density
    assumption actually breaks. Measured against exactly such an implementation.
    """
    store.connection.execute("DELETE FROM events WHERE sequence = ?", (sequence,))
    store.connection.commit()


def _delete_tail(store: StateStore) -> None:
    """Manufacture a real hole exactly the way the decision document measured one."""
    store.connection.execute(
        "DELETE FROM events WHERE sequence = (SELECT MAX(sequence) FROM events WHERE run_id = ?)",
        (RUN,),
    )
    store.connection.commit()


class _StoreCase(unittest.TestCase):
    """A real database in a temp dir, with one run created and nothing appended yet."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "state.sqlite3"
        self.store = StateStore(self.path)
        self.addCleanup(self.store.close)
        # create_run writes a RUN_CREATED event, so this run holds exactly one row and is
        # not empty. "Idle" below means "created but not appended to", never "zero rows".
        self.store.create_run(RunState(run_id=RUN, task_id=TASK))


class TheLogIsNotDenseAndDeliveryDoesNotPretendItIs(_StoreCase):
    """Requirement 1: a real hole is delivered in full, and is never called a loss."""

    def test_a_real_hole_exists_and_is_delivered_in_full(self) -> None:
        _append(self.store, "one")
        _append(self.store, "two")
        _delete_tail(self.store)
        _append(self.store, "after-the-hole")

        page = self.store.follow(RUN)
        sequences = [int(event["sequence"]) for event in page.events]
        # RUN_CREATED (written by create_run) carries no "marker", so the payload is read only
        # from the rows this test appended -- the product writes both shapes into one table.
        markers = [
            event["payload"]["header"]["marker"]
            for event in page.events
            if event["event_type"] == "REQUEST_HEADER"
        ]

        # The hole is real rather than asserted from theory: the ids are not contiguous.
        self.assertIn(2, [b - a for a, b in zip(sequences, sequences[1:])],
                      f"no hole was produced, so this test proves nothing: {sequences}")
        # ...and every surviving row is still delivered, in order, despite the hole.
        self.assertEqual(sequences, sorted(sequences))
        self.assertEqual(sequences, [1, 2, 4])
        # "two" was the tail row that was deleted to create the hole, so it is gone by
        # construction; the surviving rows must all arrive, and the hole must not hide any.
        self.assertEqual(markers, ["one", "after-the-hole"])

    def test_a_hole_in_the_middle_delivers_the_whole_remaining_log(self) -> None:
        """THE load-bearing non-density test: the gap sits inside the paged range.

        A tail hole (the test above) cannot catch a ``next == last + 1`` implementation: the
        deleted row is the last one, so the surviving prefix still satisfies adjacency and an
        ``expected`` counter stays aligned. A **middle** hole is where a density assumption
        actually breaks: the counter stops matching partway through and everything after the
        gap is silently dropped -- with ``has_more=False`` and a cursor left behind, so the
        follower would conclude the run has no events at all while the rows sit on disk.

        Measured against that implementation: ``delivered=[]`` while ground truth was
        ``[1, 2, 4, 5, 6]``. This test goes red there, which is the point of it.
        """
        for index in range(5):
            _append(self.store, f"e{index}")  # RUN_CREATED + 5 == sequences 1..6
        _delete_middle(self.store, 3)

        expected = [1, 2, 4, 5, 6]
        page = self.store.follow(RUN)
        delivered = [int(event["sequence"]) for event in page.events]

        self.assertEqual(delivered, expected, "a middle hole dropped the rows after the gap")
        self.assertTrue(delivered, "nothing at all was delivered from a run that has 5 events")
        self.assertEqual(page.has_more, False)
        self.assertEqual(page.cursor, 6, "the cursor did not advance past the gap")
        self.assertEqual(page.watermark, 6)

        # Paging across the middle hole must also deliver everything exactly once.
        self.assertEqual(_drain(self.store, limit=1), expected)
        self.assertEqual(_drain(self.store, limit=2), expected)

    def test_a_first_page_starting_on_a_gap_is_not_emptied(self) -> None:
        """The sharpest form: the very first row after the cursor is missing.

        With ``after_sequence=-1`` a density assumption starts its counter at 0 and expects
        1; when sequence 1 itself is absent it delivers nothing at all. The contract is
        ``> cursor``, not ``cursor + 1``, so the first surviving row must still arrive.
        """
        _append(self.store, "e0")  # RUN_CREATED=1, this append=2
        _delete_middle(self.store, 1)  # the run now starts at sequence 2

        page = self.store.follow(RUN, after_sequence=-1)
        self.assertEqual([int(event["sequence"]) for event in page.events], [2])
        self.assertEqual(page.cursor, 2)
        self.assertEqual(page.watermark, 2)

    def test_a_hole_is_not_reported_as_a_missing_event(self) -> None:
        """The control for the test above: no density check may exist anywhere.

        A ``next == last + 1`` assumption would either stall once past a hole or drop the
        rows after it. Both show up here as a short delivery or a ``has_more`` that never
        clears while the loop is at the hole.
        """
        _append(self.store, "a")
        _append(self.store, "b")
        _delete_tail(self.store)
        _append(self.store, "c")

        actual = _sequences(self.store)
        # Opposite control first: prove the hole is real, so a dense-log implementation
        # would genuinely have something to trip over.
        self.assertNotEqual(actual, list(range(1, len(actual) + 1)),
                            "the ids came out dense, so this control is void")
        self.assertEqual(actual, [1, 2, 4])

        # Paging across the hole still terminates and delivers everything exactly once.
        self.assertEqual(_drain(self.store, limit=1), actual)


class TheCursorResumesWithoutLossOrDuplication(_StoreCase):
    """Requirement 2: ``limit=1`` forces many pages; the union equals what was written."""

    def test_paging_with_limit_one_delivers_the_writers_commits_exactly(self) -> None:
        for index in range(6):
            _append(self.store, f"e{index}")
        written = _sequences(self.store)

        delivered = _drain(self.store, limit=1)

        self.assertEqual(len(written), 7, "6 appends plus the RUN_CREATED row create_run writes")
        self.assertEqual(delivered, written, "paging lost order or content")
        self.assertEqual(len(delivered), len(set(delivered)), "a page boundary duplicated a row")

    def test_page_boundaries_do_not_duplicate_or_skip_a_row(self) -> None:
        """Every page size over the same log must agree with every other."""
        for index in range(7):
            _append(self.store, f"e{index}")
        reference = _drain(self.store, limit=1)
        for limit in (2, 3, 4, 8, 500):
            self.assertEqual(_drain(self.store, limit=limit), reference, f"limit={limit} disagreed")

    def test_a_page_is_bounded_by_limit_and_says_whether_more_remains(self) -> None:
        for index in range(5):
            _append(self.store, f"e{index}")
        page = self.store.follow(RUN, limit=3)
        self.assertEqual([event["sequence"] for event in page.events], [1, 2, 3])
        self.assertTrue(page.has_more, "a truncated page claimed to be the end")

        last = self.store.follow(RUN, limit=100)
        self.assertFalse(last.has_more, "a page covering the whole log claimed more remained")

    def test_has_more_comes_from_a_real_row_not_from_the_page_being_full(self) -> None:
        """Exact-boundary control: with limit == row count there is nothing more to fetch."""
        _append(self.store, "e0")  # RUN_CREATED + one append == exactly 2 rows
        page = self.store.follow(RUN, limit=2)
        self.assertEqual(len(page.events), 2)
        self.assertFalse(page.has_more, "has_more was inferred from the page being full")


class TheWatermarkIsTheOnlyLicenceToSayCaughtUp(_StoreCase):
    """Requirement 3: ``cursor == watermark`` is the catch-up criterion."""

    def test_an_idle_run_has_a_correct_watermark(self) -> None:
        page = self.store.follow(RUN)
        self.assertEqual(page.watermark, 1)
        self.assertEqual(page.cursor, page.watermark, "a freshly created run is already caught up")
        self.assertFalse(page.has_more)

    def test_the_watermark_does_not_follow_the_page(self) -> None:
        for index in range(5):
            _append(self.store, f"e{index}")
        page = self.store.follow(RUN, limit=2)
        # The page holds 2 of 6 rows; the watermark must still describe the whole log.
        self.assertEqual([event["sequence"] for event in page.events], [1, 2])
        self.assertGreater(page.watermark, page.cursor, "watermark followed the page, not the log")

    def test_cursor_equals_watermark_only_after_the_final_page(self) -> None:
        for index in range(5):
            _append(self.store, f"e{index}")
        cursor = -1
        verdicts: list[bool] = []
        while True:
            page = self.store.follow(RUN, after_sequence=cursor, limit=2)
            cursor = page.cursor
            verdicts.append(cursor == page.watermark)
            if not page.has_more:
                break
        self.assertEqual(verdicts, [False, False, True], "caught-up was declared before the last page")

    def test_a_new_append_retracts_the_caught_up_verdict(self) -> None:
        """The criterion is re-derived by the reader, never remembered by the follower."""
        page = self.store.follow(RUN)
        self.assertEqual(page.cursor, page.watermark)
        _append(self.store, "late")
        # The verdict is re-derived from a fresh read: the watermark must have moved past the
        # cursor the follower was still holding, so the old cursor is no longer caught up.
        still_old = self.store.follow(RUN, after_sequence=page.cursor - 1)
        self.assertGreater(still_old.watermark, page.cursor,
                           "the watermark did not move after a write")
        self.assertNotEqual(page.cursor, still_old.watermark,
                            "the stale cursor still compared equal to the new watermark")
        # ...and consuming the new row does catch up again, which is the point of the cursor.
        after = self.store.follow(RUN, after_sequence=page.cursor)
        self.assertEqual(after.cursor, after.watermark)
        self.assertEqual([event["payload"]["header"]["marker"] for event in after.events], ["late"])


class AnUnknownRunFailsLoudlyInsteadOfLookingEmpty(_StoreCase):
    """Requirement 4: "no such run" and "run with no events" must not be conflated."""

    def test_an_unknown_run_raises_keyerror(self) -> None:
        with self.assertRaises(KeyError):
            self.store.follow("run-that-was-never-created")

    def test_the_control_a_known_run_returns_a_page_instead(self) -> None:
        """Without this, the test above would also pass if follow raised on everything."""
        page = self.store.follow(RUN)
        self.assertIsInstance(page, FollowPage)
        self.assertEqual(page.watermark, 1)

    def test_a_read_only_store_can_also_follow(self) -> None:
        """``read_only=True`` is an existing product path; following must work there too."""
        _append(self.store, "e0")
        self.store.close()
        reader = StateStore(self.path, read_only=True)
        self.addCleanup(reader.close)
        self.assertEqual(_drain(reader, limit=1), [1, 2])
        with self.assertRaises(KeyError):
            reader.follow("run-that-was-never-created")


class AnEmptyPageKeepsTheCursorInsteadOfRewindingToZero(_StoreCase):
    """Requirement 7: polling an idle run must not send the follower back to the start."""

    def test_an_empty_page_keeps_the_cursor_it_was_given(self) -> None:
        for index in range(3):
            _append(self.store, f"e{index}")
        caught_up = self.store.follow(RUN)
        self.assertEqual(caught_up.cursor, caught_up.watermark)

        again = self.store.follow(RUN, after_sequence=caught_up.cursor)
        self.assertEqual(again.events, [])
        self.assertEqual(again.cursor, caught_up.cursor, "the cursor degraded on an empty page")
        self.assertNotEqual(again.cursor, 0, "an idle poll rewound the cursor to 0")
        self.assertFalse(again.has_more)

    def test_the_cursor_keeps_a_non_zero_value_that_was_passed_in(self) -> None:
        """A 0 fallback would be indistinguishable from a real cursor, so it is never used."""
        page = self.store.follow(RUN, after_sequence=12345)
        self.assertEqual(page.events, [])
        self.assertEqual(page.cursor, 12345)
        # The watermark still describes the run, not the caller's cursor.
        self.assertEqual(page.watermark, 1)


class TheShortReadDiscipline(_StoreCase):
    """Requirement 5: following must not hold a read transaction on this connection."""

    def test_the_connection_is_not_left_in_a_transaction_after_reading(self) -> None:
        for index in range(4):
            _append(self.store, f"e{index}")
        self.store.follow(RUN, after_sequence=-1, limit=2)
        self.store.follow(RUN, after_sequence=2, limit=2)
        self.store.follow(RUN, after_sequence=99, limit=2)
        self.assertFalse(
            self.store.connection.in_transaction,
            "follow left an open transaction; on journal_mode=delete that blocks the writer",
        )

    def test_a_writer_can_append_on_another_connection_right_after_a_follow(self) -> None:
        """The load-bearing short-read assertion: ``follow`` must hold no lock on return.

        ``in_transaction`` alone is too soft. A read lock taken *inside* the method and held
        across its two statements is invisible once it returns, yet it is exactly what stalls
        the single writer. The assertion that carries the load is therefore behavioural: call
        ``follow``, then have an independent connection write, and require that write to
        succeed. This is the control that goes red when ``follow`` opens a transaction.
        """
        for index in range(4):
            _append(self.store, f"e{index}")
        for after in (-1, 2, 99):
            self.store.follow(RUN, after_sequence=after, limit=2)

        writer = StateStore(self.path)
        self.addCleanup(writer.close)
        try:
            _append(writer, "after-follow")
        except sqlite3.OperationalError as error:  # pragma: no cover - the failure under test
            self.fail(f"an independent writer was blocked right after follow(): {error}")

        # The write really landed: both connections now read the same watermark.
        self.assertEqual(writer.follow(RUN).watermark, self.store.follow(RUN).watermark)
        self.assertEqual(writer.follow(RUN).watermark, 6)

    def test_the_journal_mode_is_delete_which_is_why_this_discipline_is_load_bearing(self) -> None:
        mode = self.store.connection.execute("PRAGMA journal_mode").fetchone()[0]
        self.assertEqual(str(mode).lower(), "delete",
                         "WAL would change store construction, which is a separate decision")

    def test_an_open_read_transaction_really_does_block_the_writer(self) -> None:
        """The measured hazard, reproduced here so the discipline is not folklore.

        This is the negative control for requirement 5: it proves that the thing
        ``follow`` avoids is genuinely fatal, rather than a style preference.
        """
        reader = StateStore(self.path, read_only=True)
        self.addCleanup(reader.close)
        reader.connection.execute("BEGIN")
        reader.connection.execute("SELECT COUNT(*) FROM events").fetchone()
        self.assertTrue(reader.connection.in_transaction)

        writer = StateStore(self.path)
        self.addCleanup(writer.close)
        with self.assertRaises(sqlite3.OperationalError) as caught:
            writer.connection.execute(
                "INSERT INTO events(run_id, event_id, event_type, payload_json, created_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (RUN, "evt-blocked", "BLOCKED", "{}", "2026-10-09T00:00:00.000+00:00"),
            )
            writer.connection.commit()
        self.assertIn("locked", str(caught.exception))

        # Release the reader, and a write now succeeds: what blocked it was the reader's
        # transaction, not anything about the row. A *different* event_id is used because
        # the failed insert may have left no row behind and event_id is UNIQUE -- reusing it
        # would turn this into a duplicate-key control instead of a lock control.
        reader.connection.rollback()
        writer.connection.execute(
            "INSERT INTO events(run_id, event_id, event_type, payload_json, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (RUN, "evt-unblocked", "UNBLOCKED", "{}", "2026-10-09T00:00:00.000+00:00"),
        )
        writer.connection.commit()
        self.assertFalse(reader.connection.in_transaction)


class TheFollowerNeverStallsTheWriter(_StoreCase):
    """Requirement 6: interleave a writer with an independent follower, N rounds."""

    ROUNDS = 30

    def test_interleaved_writes_and_polls_deliver_everything_with_zero_writer_failures(self) -> None:
        reader = StateStore(self.path, read_only=True)
        self.addCleanup(reader.close)

        delivered: list[int] = []
        cursor = -1
        failures: list[str] = []
        for round_index in range(self.ROUNDS):
            try:
                _append(self.store, f"r{round_index}")
            except sqlite3.OperationalError as error:  # pragma: no cover - the failure
                failures.append(f"round {round_index}: {error}")
                continue
            page = reader.follow(RUN, after_sequence=cursor, limit=500)
            delivered.extend(int(event["sequence"]) for event in page.events)
            cursor = page.cursor

        # A writer blocked by the follower is the harm this design exists to prevent.
        self.assertEqual(failures, [], "the follower blocked the writer")

        # Converse: nothing was lost while the two ran interleaved.
        final = reader.follow(RUN, after_sequence=cursor, limit=500)
        delivered.extend(int(event["sequence"]) for event in final.events)
        cursor = final.cursor
        expected = _sequences(self.store)
        # RUN_CREATED (round 0's poll sees it) plus one row per completed round.
        self.assertEqual(delivered, expected, "interleaved polling lost or duplicated a row")
        self.assertEqual(len(delivered), self.ROUNDS + 1)
        self.assertEqual(cursor, final.watermark, "the follower did not actually catch up")

    def test_the_pages_read_during_interleaving_never_leave_a_transaction_open(self) -> None:
        reader = StateStore(self.path, read_only=True)
        self.addCleanup(reader.close)
        for round_index in range(self.ROUNDS):
            _append(self.store, f"r{round_index}")
            reader.follow(RUN, limit=500)
            self.assertFalse(reader.connection.in_transaction,
                             f"round {round_index} left the reader holding a transaction")


if __name__ == "__main__":
    unittest.main()

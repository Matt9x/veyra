"""PW-3.3: the durable two-queue steering inbox (DURABLE_INBOX, default OFF).

Contract locked here:

1. Flag ships OFF (same env-only discipline as every capability).
2. Two queues, two delivery rules: drain_steers empties the steer queue;
   promote_followup yields exactly one entry per call.
3. At most once: a popped entry is gone from the journal replay -- a crash
   between pop and apply loses the entry (never delivers it twice).
4. Durable: a fresh DurableInbox on the same journal path reconstructs the
   pending queues; a torn tail line is dropped, never poisons.
5. Refusals: empty text, over-long text, full inbox, unknown kind.
6. Authority boundary: the queue moves text only -- no API here touches
   TaskSpec, budget, or permissions (structural: the class holds none).
7. Replay determinism: interleaved push/pop sequences rebuild identically.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from veritas.campaign_flags import flag_by_name, resolve_flag
from veritas.inbox import (
    MAX_INBOX_ENTRIES,
    MAX_INBOX_TEXT_CHARS,
    DurableInbox,
)


class FlagTests(unittest.TestCase):
    def test_durable_inbox_ships_off(self):
        spec = flag_by_name("DURABLE_INBOX")
        self.assertFalse(spec.default)
        self.assertFalse(resolve_flag(spec, environ={}))
        self.assertTrue(resolve_flag(spec, environ={"VERITAS_FLAG_DURABLE_INBOX": "on"}))


class QueueSemanticsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="pw33-")
        self.path = Path(self._tmp.name) / "inbox.jsonl"

    def tearDown(self):
        self._tmp.cleanup()

    def test_steer_drains_to_empty_followup_one_per_call(self):
        inbox = DurableInbox(self.path)
        inbox.push("steer", "focus on the parser")
        inbox.push("steer", "actually the tests first")
        inbox.push("followup", "after that, write the report")
        inbox.push("followup", "and update the changelog")
        steers = inbox.drain_steers()
        self.assertEqual([e["text"] for e in steers], ["focus on the parser", "actually the tests first"])
        self.assertEqual(inbox.drain_steers(), [], "steer drain is emptying, not one-per-boundary")
        first = inbox.promote_followup()
        self.assertEqual(first["text"], "after that, write the report")
        self.assertEqual(inbox.promote_followup()["text"], "and update the changelog")
        self.assertIsNone(inbox.promote_followup())

    def test_pop_is_durable_at_most_once(self):
        inbox = DurableInbox(self.path)
        entry = inbox.push("steer", "change course")
        inbox.drain_steers()
        reopened = DurableInbox(self.path)
        self.assertEqual(reopened.pending(), {"steer": 0, "followup": 0})
        self.assertEqual(reopened.drain_steers(), [], "a popped entry cannot deliver twice")

    def test_replay_reconstructs_pending_across_restart(self):
        inbox = DurableInbox(self.path)
        inbox.push("steer", "s1")
        inbox.push("followup", "f1")
        inbox.push("followup", "f2")
        inbox.drain_steers()
        inbox.promote_followup()
        reopened = DurableInbox(self.path)
        self.assertEqual(reopened.pending(), {"steer": 0, "followup": 1})
        self.assertEqual(reopened.promote_followup()["text"], "f2")


class RefusalTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="pw33r-")
        self.path = Path(self._tmp.name) / "inbox.jsonl"
        self.inbox = DurableInbox(self.path)

    def tearDown(self):
        self._tmp.cleanup()

    def test_empty_and_overlong_text_refused(self):
        with self.assertRaises(ValueError):
            self.inbox.push("steer", "   ")
        with self.assertRaises(ValueError):
            self.inbox.push("steer", "x" * (MAX_INBOX_TEXT_CHARS + 1))

    def test_unknown_kind_refused(self):
        with self.assertRaises(ValueError):
            self.inbox.push("command", "rm -rf /")

    def test_full_inbox_refused(self):
        for i in range(MAX_INBOX_ENTRIES):
            self.inbox.push("steer", f"msg {i}" if i % 2 else f"m{i}")
        with self.assertRaises(ValueError):
            self.inbox.push("steer", "one more")

    def test_torn_tail_line_dropped_not_poisoning(self):
        inbox = DurableInbox(self.path)
        inbox.push("steer", "good entry")
        with self.path.open("a", encoding="utf-8") as journal:
            journal.write('{"op":"push","kind":"steer","text":"torn')  # no newline, invalid JSON
        reopened = DurableInbox(self.path)
        self.assertEqual(reopened.pending()["steer"], 1)
        self.assertTrue(any(r.get("reason") == "torn_line" for r in reopened.dropped_records))


if __name__ == "__main__":
    unittest.main()

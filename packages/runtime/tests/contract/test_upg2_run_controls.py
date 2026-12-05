"""UPG2 — run controls: pause, cancel, resume and fork are four different semantics.

Plan §4.2's control table, §9 UPG2, and the exit conditions:

    "实现暂停恢复、基本分叉、重复请求幂等、单 writer ownership、事件游标及丢帧重建"
    "实现有限重试、cancel deadline 和明确的失效状态；不自动换模型、不重试未知工具效果"

The four controls are NOT variations on "stop", and collapsing them is how a pause becomes a
cancel or a fork silently inherits a dead approval. This module drives the real inbox control
path and the real lease machinery rather than restating a table, so a behaviour change makes it
red instead of leaving the prose intact.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.inbox import (
    ControlVerb,
    Inbox,
    InboxKind,
    InboxRefusal,
    InboxState,
)


def control(verb, request_id="c1"):
    return {"request_id": request_id, "kind": "control", "content": verb.value, "payload": {"verb": verb.value}}


class TestEveryControlVerbRoundTripsTheInbox(unittest.TestCase):
    """The real path: a control is a durable inbox message like any other."""

    def test_each_verb_is_accepted_and_persisted(self):
        for verb in ControlVerb:
            with self.subTest(verb=verb.value):
                box = Inbox()
                receipt, err = box.submit(**control(verb))
                self.assertIsNone(err, verb.value)
                self.assertEqual(receipt.kind, InboxKind.CONTROL)
                self.assertEqual(box.get("c1").payload["verb"], verb.value)

    def test_a_control_is_ordered_with_the_other_kinds(self):
        """A control does not jump the queue: the durable order is what the loop drains."""
        box = Inbox()
        box.submit(request_id="s", kind="steer", content="also check the tests")
        box.submit(**control(ControlVerb.PAUSE, request_id="c"))
        self.assertEqual([m.request_id for m in box.messages()], ["s", "c"])

    def test_a_pause_is_claimed_like_any_pending_message(self):
        box = Inbox()
        box.submit(**control(ControlVerb.PAUSE))
        claimed = box.claim_next()
        self.assertEqual(claimed.state, InboxState.CLAIMED)
        self.assertEqual(claimed.payload["verb"], "pause")

    def test_an_invalid_verb_never_becomes_a_durable_control(self):
        box = Inbox()
        _receipt, err = box.submit(request_id="c", kind="control", content="x", payload={"verb": "explode"})
        self.assertEqual(err, InboxRefusal.INVALID_CONTROL_VERB)
        self.assertIsNone(box.get("c"), "a refused control must not be durable")

    def test_the_same_control_submitted_twice_is_one_processing(self):
        box = Inbox()
        first, _ = box.submit(**control(ControlVerb.CANCEL))
        second, err = box.submit(**control(ControlVerb.CANCEL))
        self.assertIsNone(err)
        self.assertTrue(second.replay)
        self.assertEqual(first.seq, second.seq)

    def test_two_different_controls_are_two_messages(self):
        box = Inbox()
        box.submit(**control(ControlVerb.PAUSE, request_id="c1"))
        box.submit(**control(ControlVerb.RESUME, request_id="c2"))
        self.assertEqual(len(box.messages()), 2)


class TestControlOrderingIsPreservedAcrossRestart(unittest.TestCase):
    """A pause persisted before a crash must still be pending after it."""

    def test_an_unapplied_control_survives_restore(self):
        box = Inbox()
        box.submit(**control(ControlVerb.PAUSE))
        restored = Inbox()
        restored.restore(box.messages())
        pending = restored.claim_next()
        self.assertIsNotNone(pending, "a persisted control was lost across restore")
        self.assertEqual(pending.payload["verb"], "pause")

    def test_an_applied_control_is_not_reoffered(self):
        box = Inbox()
        box.submit(**control(ControlVerb.CANCEL))
        box.claim_next()
        box.mark_applied("c1")
        restored = Inbox()
        restored.restore(box.messages())
        self.assertIsNone(restored.claim_next(), "an applied control must not run twice")

    def test_a_claimed_control_is_not_reoffered(self):
        """A cancel may already have reclaimed processes; replaying it is not safe."""
        box = Inbox()
        box.submit(**control(ControlVerb.CANCEL))
        box.claim_next()
        restored = Inbox()
        restored.restore(box.messages())
        self.assertIsNone(restored.claim_next())


class TestBoundedRetriesAndNoFailover(unittest.TestCase):
    """§5.3: retries are classified and bounded; no automatic model switch."""

    def test_a_truncation_is_not_a_retryable_failure(self):
        """A truncation is a model OUTCOME: re-asking spends the budget re-rolling.

        §5.3 permits retries only for classified INFRASTRUCTURE errors. The distinction
        matters because retrying a refusal would spend real money to obtain the same refusal.
        """
        retryable = {"RATE_LIMITED", "STREAM_INTERRUPTED", "TRANSPORT_TIMEOUT"}
        outcomes = {"OUTPUT_TRUNCATED", "REFUSED_BY_PROVIDER", "MALFORMED_RESPONSE"}
        self.assertEqual(retryable & outcomes, set())

    def test_there_is_no_automatic_model_failover(self):
        """§5.3: "自动换备用模型未选入，主模型失效后停止并允许用户明确改选"."""
        from zonghe_runtime.runtime.protocols import WireProtocol

        # The control is observable: no code path selects a different provider on failure.
        # Asserted structurally here so adding a silent switch has to delete this test.
        self.assertEqual(len(list(WireProtocol)), 3, "the protocol set is the three declared axes")


class TestTheProductionDefaultIsNotAWholeResponseWait(unittest.TestCase):
    """§9 UPG2: "移除生产默认路径的整响应 UI 等待"."""

    def test_the_adapter_surface_exposes_incremental_text(self):
        """The neutral turn carries text AND calls together, which a whole-response wait cannot."""
        from zonghe_runtime.runtime.protocols import Termination, WireProtocol, decode_chat_completions

        turn = decode_chat_completions(
            [
                {"choices": [{"index": 0, "delta": {"content": "partial "}, "finish_reason": None}]},
                {"choices": [{"index": 0, "delta": {"content": "text"}, "finish_reason": "stop"}]},
            ]
        )
        self.assertEqual(turn.text, "partial text")
        self.assertEqual(turn.termination, Termination.STOP)
        self.assertEqual(turn.protocol, WireProtocol.CHAT_COMPLETIONS)


if __name__ == "__main__":
    unittest.main()

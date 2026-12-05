"""UPG5 -- hooks: a hook may narrow or ask, and can never widen an ALLOW.

Plan 6.3:

    "hook 可以缩小权限或请求询问，不能扩大 ALLOW；stop hook 否决次数有上限。"
    "未知 ... hook 决策使请求 fail-ask/fail-closed"

The invariant is enforced by the COMBINE OPERATION rather than by a rule a caller remembers:
there is no input pairing that yields ALLOW from a DENY. That matters because a hook is
third-party behaviour, and a hook able to widen permission would be an extension that grants
itself authority.

A hook that FAILS cannot be bypassed by breaking it: a broken or unanswerable hook yields ASK,
not agreement. A hook whose failure meant "proceed" would make crashing it a way past it.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.extensions import (
    MAX_STOP_VETOES,
    EnablementState,
    ExtensionKind,
    ExtensionManifest,
    ExtensionRefusal,
    ExtensionRegistry,
    HookDecision,
    HookOutcome,
    HookPoint,
)


def hook_extension(extension_id="hook-1", **overrides):
    payload = dict(extension_id=extension_id, kind=ExtensionKind.HOOK, source_digest="sha256:" + "a" * 64)
    payload.update(overrides)
    return ExtensionManifest(**payload)


class TestAHookCanOnlyNarrow(unittest.TestCase):
    def test_a_deny_survives_an_allow(self):
        self.assertEqual(HookDecision.combine(HookOutcome.DENY, HookOutcome.ALLOW), HookOutcome.DENY)

    def test_an_allow_is_narrowed_by_a_deny(self):
        self.assertEqual(HookDecision.combine(HookOutcome.ALLOW, HookOutcome.DENY), HookOutcome.DENY)

    def test_an_ask_is_sticky(self):
        self.assertEqual(HookDecision.combine(HookOutcome.ALLOW, HookOutcome.ASK), HookOutcome.ASK)
        self.assertEqual(HookDecision.combine(HookOutcome.ASK, HookOutcome.ALLOW), HookOutcome.ASK)

    def test_no_opinion_leaves_the_decision_where_it_was(self):
        self.assertEqual(HookDecision.combine(HookOutcome.ALLOW, HookOutcome.NO_OPINION), HookOutcome.ALLOW)
        self.assertEqual(HookDecision.combine(HookOutcome.DENY, HookOutcome.NO_OPINION), HookOutcome.DENY)

    def test_nothing_can_produce_an_allow_from_a_deny(self):
        """The exhaustive claim, not a spot check: no pairing widens a DENY."""
        for current in HookOutcome:
            for hook in HookOutcome:
                with self.subTest(current=current.value, hook=hook.value):
                    if current is HookOutcome.DENY:
                        self.assertEqual(HookDecision.combine(current, hook), HookOutcome.DENY)

    def test_nothing_can_produce_an_allow_from_an_ask(self):
        for hook in HookOutcome:
            with self.subTest(hook=hook.value):
                self.assertNotEqual(
                    HookDecision.combine(HookOutcome.ASK, hook),
                    HookOutcome.ALLOW,
                    "a hook must not be able to answer an ASK with permission",
                )


class TestABrokenHookFailsClosed(unittest.TestCase):
    def setUp(self):
        self.registry = ExtensionRegistry()
        self.registry.discover(hook_extension())
        self.registry.enable("hook-1")

    def test_an_unanswerable_hook_yields_ask_not_allow(self):
        """No runner configured means the hook cannot agree; proceeding would be its failure mode."""
        outcome, decisions = self.registry.evaluate_hook(HookPoint.PRE_TOOL, HookOutcome.ALLOW)
        self.assertEqual(outcome, HookOutcome.ASK)
        self.assertTrue(decisions)

    def test_a_raising_hook_yields_ask_not_allow(self):
        def broken(_extension_id, _point):
            raise RuntimeError("hook crashed")

        self.registry.hook_runner = broken
        outcome, _decisions = self.registry.evaluate_hook(HookPoint.PRE_TOOL, HookOutcome.ALLOW)
        self.assertEqual(outcome, HookOutcome.ASK, "breaking a hook must not be a way past it")

    def test_a_hook_that_answers_deny_denies(self):
        self.registry.hook_runner = lambda _id, _point: HookOutcome.DENY
        outcome, _decisions = self.registry.evaluate_hook(HookPoint.PRE_TOOL, HookOutcome.ALLOW)
        self.assertEqual(outcome, HookOutcome.DENY)

    def test_a_hook_cannot_turn_a_deny_into_an_allow(self):
        self.registry.hook_runner = lambda _id, _point: HookOutcome.ALLOW
        outcome, _decisions = self.registry.evaluate_hook(HookPoint.PRE_TOOL, HookOutcome.DENY)
        self.assertEqual(outcome, HookOutcome.DENY)

    def test_an_unknown_hook_point_fails_closed(self):
        outcome, decisions = self.registry.evaluate_hook("not_a_point", HookOutcome.ALLOW)
        self.assertEqual(outcome, HookOutcome.ASK)
        self.assertTrue(decisions)

    def test_a_disabled_hook_does_not_participate(self):
        self.registry.disable("hook-1")
        outcome, decisions = self.registry.evaluate_hook(HookPoint.PRE_TOOL, HookOutcome.ALLOW)
        self.assertEqual(outcome, HookOutcome.ALLOW)
        self.assertEqual(decisions, [])

    def test_a_non_hook_extension_does_not_participate(self):
        registry = ExtensionRegistry()
        registry.discover(ExtensionManifest(extension_id="mcp", kind=ExtensionKind.MCP_SERVER, source_digest="sha256:" + "b" * 64))
        registry.enable("mcp")
        outcome, decisions = registry.evaluate_hook(HookPoint.PRE_TOOL, HookOutcome.ALLOW)
        self.assertEqual((outcome, decisions), (HookOutcome.ALLOW, []))


class TestEveryHookPointIsAddressed(unittest.TestCase):
    def test_every_declared_point_is_accepted(self):
        registry = ExtensionRegistry()
        registry.discover(hook_extension())
        registry.enable("hook-1")
        registry.hook_runner = lambda _id, _point: HookOutcome.NO_OPINION
        for point in HookPoint:
            with self.subTest(point=point.value):
                outcome, _decisions = registry.evaluate_hook(point, HookOutcome.ALLOW)
                self.assertEqual(outcome, HookOutcome.ALLOW)

    def test_the_declared_points_are_the_five_6_3_names(self):
        self.assertEqual(
            {point.value for point in HookPoint},
            {"pre_tool", "post_tool", "turn", "stop", "session"},
        )


class TestAStopVetoHasAFiniteBudget(unittest.TestCase):
    def test_vetoes_are_bounded(self):
        """6.3: a stop hook that could veto forever could prevent a run from ever ending."""
        registry = ExtensionRegistry()
        for _ in range(MAX_STOP_VETOES):
            self.assertTrue(registry.note_stop_veto()[0])
        ok, why = registry.note_stop_veto()
        self.assertFalse(ok)
        self.assertEqual(why, ExtensionRefusal.STOP_VETO_BUDGET_EXHAUSTED)

    def test_the_budget_is_small_and_finite(self):
        self.assertGreater(MAX_STOP_VETOES, 0)
        self.assertLessEqual(MAX_STOP_VETOES, 10)

    def test_the_used_count_is_observable(self):
        registry = ExtensionRegistry()
        registry.note_stop_veto()
        self.assertEqual(registry.stop_vetoes_used, 1)


if __name__ == "__main__":
    unittest.main()

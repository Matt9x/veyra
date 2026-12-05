"""PW-6.4: n-gram repetition advisory hardening (NGRAM_DOOM, default OFF).

The advisory exists to NOTICE repetition, never to block (the doom gate does
that, on call identity). Hardening means: CJK behaves correctly, short texts
do not false-fire, the threshold is pinned, and the advisory never becomes
a denial.

1. Flag ships OFF (the advisory is gated with the doom family).
2. CJK: identical multi-char text repeats; different text does not.
3. SHORT texts never fire -- a two-character exchange repeated is a
   conversation, not a loop (the false-positive guard).
4. The similarity threshold is a pinned constant.
5. The advisory returns a stable SUMMARY string (digest-suffixed), never the
   text itself -- it is loggable.
6. It never raises, never denies, never returns a verdict.
"""
from __future__ import annotations

import unittest

from veritas.campaign_flags import flag_by_name, resolve_flag
from veritas.doom_loop import (
    ADVISORY_GRAM,
    ADVISORY_RATIO_THRESHOLD,
    ADVISORY_WINDOW,
    text_repeat_advisory,
)


class FlagTests(unittest.TestCase):
    def test_ngram_doom_ships_off(self):
        spec = flag_by_name("NGRAM_DOOM")
        self.assertFalse(spec.default)
        self.assertFalse(resolve_flag(spec, environ={}))
        self.assertTrue(resolve_flag(spec, environ={"VERITAS_FLAG_NGRAM_DOOM": "1"}))


class CjkTests(unittest.TestCase):
    def test_identical_cjk_repeats(self):
        text = "这是一段重复的中文内容用于测试防循环检测机制是否工作"
        self.assertIsNotNone(text_repeat_advisory([text, text]))

    def test_different_cjk_does_not_fire(self):
        self.assertIsNone(text_repeat_advisory([
            "第一段完全不同的中文内容在这里描述一个现象",
            "第二段内容讲的是另一个完全无关的主题",
        ]))

    def test_cjk_with_whitespace_noise_still_matches(self):
        text = "重复的中文内容用于测试"
        self.assertIsNotNone(text_repeat_advisory([text, "  " + text + "\n"]))


class FalsePositiveGuardTests(unittest.TestCase):
    def test_short_text_never_fires(self):
        self.assertIsNone(text_repeat_advisory(["a", "a"]))
        self.assertIsNone(text_repeat_advisory(["ok", "ok"]))
        self.assertIsNone(text_repeat_advisory(["好的", "好的"]))

    def test_one_text_is_not_a_repetition(self):
        self.assertIsNone(text_repeat_advisory(["only one"]))

    def test_empty_texts_are_ignored(self):
        self.assertIsNone(text_repeat_advisory(["", "", ""]))


class ConstantsTests(unittest.TestCase):
    def test_constants_are_pinned(self):
        self.assertEqual(ADVISORY_GRAM, 8)
        self.assertEqual(ADVISORY_WINDOW, 6)
        self.assertEqual(ADVISORY_RATIO_THRESHOLD, 0.8)


class SummaryShapeTests(unittest.TestCase):
    def test_summary_is_stable_and_carries_no_text(self):
        text = "这是一段重复的中文内容用于测试防循环检测机制是否工作"
        first = text_repeat_advisory([text, text])
        second = text_repeat_advisory([text, text])
        self.assertEqual(first, second, "identical inputs give identical summaries")
        self.assertNotIn(text, first, "the summary never carries the text")
        self.assertTrue(first.startswith("8GRAM_REPEAT("))
        self.assertIn("#", first)

    def test_it_never_raises(self):
        for value in ([], ["x"], ["x", "x"], ["", ""], [None, None]):
            try:
                text_repeat_advisory(value)
            except Exception as exc:  # noqa: BLE001 - the advisory must never raise
                self.fail(f"advisory raised {type(exc).__name__} for {value!r}")


if __name__ == "__main__":
    unittest.main()

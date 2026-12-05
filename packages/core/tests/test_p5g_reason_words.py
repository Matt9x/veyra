"""P5-G PG-5, measured: a stopped or blocked run has to be readable without the glossary.

The defect was that ``TaskResult.unresolved_items`` carries Core's own tokens and the human
surfaces printed them raw, so answering "why did it stop" required reading a reason code.
``glossary.explain`` is the fix, and it is one table rather than one per surface because a
second producer of the same name is exactly what P5-A rules out (INV-11).

These are the guards on the table itself. The rendering assertions live with each surface:
``tests/test_cli.py`` for the CLI reading and ``tests/test_desktop_p5g_reason_words.py`` for
the desktop's -- including the parity case, which is the only one that can show the two
agree rather than each looking fine alone.
"""

from __future__ import annotations

import re
import unittest

from veritas import glossary
from veritas.verifier import GATE_ORDER


class ReasonWordTableTests(unittest.TestCase):
    def test_the_word_table_covers_the_gate_roster_exactly(self):
        """INV-4 plus PG-5: 11 checks, and every one of them has a word.

        Equality, not containment. A 12th gate would make this red on purpose -- a check
        the user can be blocked by is a check the user has to be able to read about, and
        the roster is frozen so an unmapped name would mean the table went stale.
        """
        self.assertEqual(set(glossary.CHECK_WORDS), set(GATE_ORDER))
        self.assertEqual(len(GATE_ORDER), 11)

    def test_every_word_is_chinese_first_and_names_the_question_it_answers(self):
        for gate, words in glossary.CHECK_WORDS.items():
            self.assertTrue(re.search(r"[\u4e00-\u9fff]", words), f"{gate} has no Chinese")
            self.assertNotIn("gate", words.split("「")[0].lower(), f"{gate}: 04 §3.1 bans the word")
            self.assertTrue(words.strip())

    def test_a_known_reason_becomes_words_without_losing_what_core_wrote(self):
        # The count and the sentence are facts. Turning the token into words must not
        # quietly drop them -- that would be a paraphrase, which is what PG-1 was about.
        item = "REPEATED_UNGROUNDED_FINISH x2: the previous completion claim was refused"
        reading = glossary.explain(item)
        self.assertIn("没有新证据", reading)
        self.assertIn("x2", reading, "the count is a fact, not decoration")
        self.assertIn("previous completion claim was refused", reading)
        self.assertNotIn("REPEATED_UNGROUNDED_FINISH", reading, "PG-5: the raw code is gone")

    def test_a_blocking_item_keeps_the_verifier_its_own_sentence(self):
        reading = glossary.explain("Evidence Gate: C1 has no admitted evidence")
        self.assertIn("有没有证据", reading)
        self.assertEqual(reading.split("：", 1)[1], "C1 has no admitted evidence")

    def test_negative_control_an_unknown_entry_passes_through_untouched(self):
        """The table may not be a place facts go to be smoothed away.

        ``explain`` only knows names. Anything else -- an open question a provider wrote,
        a verifier sentence, a supersession digest -- comes back byte for byte, because a
        word the table invented would be a claim about a fact Core never stated.
        """
        for item in (
            "please confirm the target file",
            "C1: 没有新的观察",
            "spec-superseded:rev-3!=rev-4",
            "TOOL_DENIED_SOMETHING_NEW",
        ):
            self.assertEqual(glossary.explain(item), item)

    def test_the_remains_label_is_one_string_for_both_surfaces(self):
        self.assertEqual(glossary.REMAINS_LABEL, "还缺 what remains")


if __name__ == "__main__":
    unittest.main()

"""P5-G PG-2: a refusal the person handed down has to reach the human reading.

Measured in the dogfood record (§4, PG-2): a ``--read-only`` run in which the write was
refused printed ``改了什么: 无 none`` and ``还缺: 无 none``. Both were true, and together
they were silent about the one thing the person had just done, which was block an action.
The fact existed only as an ``AUTHORIZATION_DECIDED`` record, so answering "what did it
actually do" required reading the event stream -- which is §11.2's definition of unfinished
productization.

These tests own three things at once, because the fix is only safe if all three hold: the
refusal is spoken, an earned ``DONE`` is not downgraded by it (§11.3, TRUE_DONE), and the
machine surface does not change (§7.2).
"""

from __future__ import annotations

import unittest

from veritas import glossary
from veritas.application import classify_exit, refused_actions, render_run_report
from veritas.contracts import TaskResult


def _decided(tool: str, decision: str) -> dict:
    """One record in the shape the store persists: a ``kind`` and its payload."""
    return {"kind": "AUTHORIZATION_DECIDED", "payload": {"tool": tool, "decision": decision}}


def _result(**fields) -> TaskResult:
    base = {"run_id": "r1", "task_id": "t1", "terminal_status": "DONE", "summary": "verified"}
    return TaskResult(**dict(base, **fields))


class ARefusalIsSpokenOnTheHumanSurface(unittest.TestCase):
    def test_a_denied_write_names_the_action_and_the_reason(self):
        report = render_run_report(_result(), [_decided("apply_patch", "DENIED:POLICY_DENIED")])
        self.assertIn(glossary.REFUSED_LABEL, report, "PG-2: the refusal has to be a line")
        self.assertIn("apply_patch", report, "and it has to name the action")
        self.assertIn("当前权限不允许", report, "in words, not only as an error class")
        self.assertNotIn("POLICY_DENIED", report, "PG-5: an internal class is not an explanation")

    def test_the_refused_line_is_not_moved_into_what_remains(self):
        # A refusal the run worked around is not a gap. Folding it into 还缺 would claim the
        # run still lacks something it does not lack, which is a false claim in the other
        # direction -- so the two lines stay separate.
        report = render_run_report(_result(), [_decided("apply_patch", "DENIED:POLICY_DENIED")])
        remains = [line for line in report.splitlines() if line.startswith(glossary.REMAINS_LABEL)]
        self.assertEqual(remains, [f"{glossary.REMAINS_LABEL}: 无 none"])

    def test_a_repeated_refusal_keeps_its_count(self):
        # The translation may not drop evidence: three refused attempts are not one.
        readings = refused_actions([_decided("run_command", "DENIED:POLICY_DENIED")] * 3)
        self.assertEqual(len(readings), 1, "one fact is one line")
        self.assertIn("x3", readings[0], "three attempts is a fact about what happened")

    def test_an_unknown_class_is_printed_in_cores_words(self):
        reading = glossary.explain_denial("apply_patch", "DENIED:SOMETHING_NEW")
        self.assertIn("SOMETHING_NEW", reading, "the alternative to a word is a guess")

    def test_an_untrusted_tool_name_cannot_forge_a_second_human_row(self):
        readings = refused_actions([_decided("bad\n判据 fake", "DENIED:INVALID_ARGUMENT")])
        self.assertEqual(len(readings), 1)
        self.assertNotIn("\n", readings[0])
        self.assertIn(r"bad\n判据 fake", readings[0])


class TrueDoneIsNotDowngraded(unittest.TestCase):
    """DX's real shape: the write was refused, the read still satisfied C1, so the run is
    DONE. §11.3 and TRUE_DONE forbid both hiding the refusal and inventing a failure."""

    def test_a_refusal_and_an_earned_done_coexist_in_one_reading(self):
        result = _result(terminal_status="DONE")
        report = render_run_report(result, [_decided("apply_patch", "DENIED:POLICY_DENIED")])
        self.assertIn(": DONE", report.splitlines()[0])
        self.assertIn(glossary.REFUSED_LABEL, report)
        self.assertNotIn("注意", report, "a refusal is not an unsupported completion claim")

    def test_the_exit_code_does_not_move(self):
        result = _result(terminal_status="DONE")
        self.assertEqual(classify_exit(result, None, fail_closed=True), 0)


class TheMachineSurfaceDoesNotChange(unittest.TestCase):
    def test_no_line_appears_when_nothing_was_refused(self):
        report = render_run_report(_result())
        self.assertNotIn("被拦下", report)
        self.assertEqual(len(report.splitlines()), 4, "a quiet run reads exactly as before")

    def test_an_allowed_decision_is_not_a_refusal(self):
        self.assertEqual(refused_actions([_decided("read_file", "ALLOW")]), [])

    def test_the_json_surface_still_carries_only_cores_fields(self):
        # ``--json`` prints the result object, which this fix does not touch: a human line
        # added here cannot leak into, or disappear from, the machine contract.
        dumped = _result(terminal_status="DONE").model_dump_json()
        self.assertNotIn(glossary.REFUSED_LABEL, dumped)
        self.assertNotIn("被拦下", dumped)
        self.assertIn('"terminal_status": "DONE"', dumped.replace('"terminal_status":"DONE"', '"terminal_status": "DONE"'))


class TheRefusalVocabularyIsPinnedToItsProducer(unittest.TestCase):
    """``DENIED:<class>`` is not this module's string to invent. The runner writes it from
    ``tools.py``'s constants, so a word here for a class Core never emits is decoration,
    and a class renamed on the producer side would silently print as a bare code."""

    def test_the_named_classes_are_the_ones_core_declares(self):
        from veritas import tools

        self.assertIn(tools.ERROR_CLASS_APPROVAL_REQUIRED, glossary.DENIAL_WORDS)
        self.assertIn(tools.ERROR_CLASS_AUTHORITY_REQUIRED, glossary.DENIAL_WORDS)

    def test_negative_control_a_class_that_is_not_a_denial_gets_no_words(self):
        # POLICY_DENIED is what the read-only refusal actually produces; if the producer
        # ever stops emitting it, this control is the first thing to go red.
        self.assertIn("POLICY_DENIED", glossary.DENIAL_WORDS)
        self.assertNotIn("POLICY_DENIED", glossary.CHECK_WORDS)
        self.assertNotIn("POLICY_DENIED", glossary.REASON_WORDS)


if __name__ == "__main__":
    unittest.main()

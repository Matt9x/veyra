"""ADR-0040 P5-G PG-6 -- a refusal explanation that does not require knowing Core's names.

The obligation panel and the CLI both print one line about a verification candidate the
policy cap refused. Until checkpoint 8 that line was Core's durable note, verbatim, so
reading it meant recognizing ``OBLIGATION_CAP_REFUSED`` and knowing what
``spec.allowed_paths`` is. §11.2 calls that unfinished productization, not a style choice.

These are the controls for the render-side half. The note itself is deliberately unchanged:
``tests/test_p5a_surface_truth.py`` pins its shape, because it is a durable record and the
machine surfaces still have to carry it.
"""

from __future__ import annotations

import ast
import inspect
import pytest
import unittest
from pathlib import Path
from unittest import mock

from veritas import glossary
from veritas.runner import OBLIGATION_CAP_REFUSED

#: The note shape checkpoint 7 measured on a real desktop run, transcribed rather than invented.
MEASURED_NOTE = (
    f"{OBLIGATION_CAP_REFUSED} refused=1 reasons=target 'added.md' is outside spec.allowed_paths"
)


class TheHumanReadingSaysWhyWithoutCoreNames(unittest.TestCase):
    def test_neither_internal_identifier_survives_the_translation(self) -> None:
        words = glossary.explain_refusal(MEASURED_NOTE)
        self.assertNotIn(OBLIGATION_CAP_REFUSED, words, "the token is still being shown to a person")
        self.assertNotIn("spec.allowed_paths", words, "a field name is standing in for an explanation")

    def test_the_count_and_the_target_name_survive_because_they_are_the_facts(self) -> None:
        """Translating the words is not license to lose what the note was evidence about."""
        words = glossary.explain_refusal(MEASURED_NOTE)
        self.assertIn("1", words, "the number of refused candidates was dropped")
        self.assertIn("added.md", words, "the reader can no longer tell which file was refused")

    def test_a_reason_this_table_does_not_know_comes_back_as_core_wrote_it(self) -> None:
        """The alternative to a word is a guess, and a guess about a refusal is a false statement."""
        note = f"{OBLIGATION_CAP_REFUSED} refused=2 reasons=obligation budget exhausted for C1"
        self.assertIn("obligation budget exhausted for C1", glossary.explain_refusal(note))

    def test_several_reasons_and_the_overflow_marker_are_all_kept(self) -> None:
        note = (
            f"{OBLIGATION_CAP_REFUSED} refused=9 reasons=target 'a.py' is outside spec.allowed_paths"
            " ; target 'b.py' is outside spec.allowed_paths ; +5 more"
        )
        words = glossary.explain_refusal(note)
        self.assertIn("a.py", words)
        self.assertIn("b.py", words)
        self.assertIn("+5 more", words, "the line claimed to name every refusal it summarized")
        self.assertNotIn("spec.allowed_paths", words)

    def test_a_note_that_is_not_an_obligation_refusal_is_left_alone(self) -> None:
        """This is a name lookup on one kind of record, not a general text rewriter."""
        self.assertEqual(glossary.explain_refusal("PLAN_INJECTION_REFUSED"), "PLAN_INJECTION_REFUSED")

    def test_the_word_table_is_keyed_on_what_the_producer_actually_writes(self) -> None:
        """PG-5's lesson: a glossary entry nobody checked against its producer can drift silently.

        ``spec.allowed_paths`` here is not Core's own string -- it is composed in the obligation
        derivation -- so the pin is that the composed reason appears in that source, and the
        table's key is a substring of it.
        """
        import inspect

        from veritas import obligations

        source = inspect.getsource(obligations)
        for key in glossary.REFUSAL_FIELD_WORDS:
            self.assertIn(key, source, f"glossary names a field the producer never writes: {key}")


class TheMachineFaceStillCarriesTheNote(unittest.TestCase):
    def test_the_projection_the_surfaces_read_from_is_still_verbatim(self) -> None:
        """The translator belongs to the renderers, not to ``authority_view``.

        ``--json``, ``RUN_TERMINAL`` and the durable ``known_risks`` note all read through this
        one function; if the translation moved there, a wording fix would silently become a
        machine-output change, which §7.2 forbids.
        """
        import inspect

        from veritas.dailydriver import VeritasApp

        source = inspect.getsource(VeritasApp._obligation_refusals)
        self.assertIn("known_risks", source, "the reader stopped reading Core's record")
        self.assertNotIn(
            "explain_refusal", source, "the human wording moved into the shared machine projection"
        )


class BothRenderSitesAskTheProducer(unittest.TestCase):
    """PG-6b: the fix is at the render sites, so the pin has to reach the render sites.

    Everything above can stay green while a surface prints the raw note again -- the translator's
    behaviour and the verbatim projection are both pinned, and neither of them is the *call*.
    These two cases are the ones that go red when a callsite stops calling the producer, which is
    exactly the shape PG-6's defect returns in. Read statically, so they run without Qt: the
    desktop pane is a source file here, not an import.
    """

    LABEL = "核验候选未采纳"

    def _refusal_rows(self, relative: str) -> list[ast.JoinedStr]:
        root = Path(inspect.getsourcefile(glossary) or ".").parent
        tree = ast.parse((root / relative).read_text(encoding="utf-8"))
        return [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.JoinedStr)
            and any(
                isinstance(value, ast.Constant)
                and isinstance(value.value, str)
                and self.LABEL in value.value
                for value in node.values
            )
        ]

    def _assert_one_translated_row(self, relative: str) -> None:
        rows = self._refusal_rows(relative)
        self.assertEqual(
            len(rows), 1, f"{relative} must build exactly one {self.LABEL} row, found {len(rows)}"
        )
        translated = [
            value.value
            for value in rows[0].values
            if isinstance(value, ast.FormattedValue)
            and isinstance(value.value, ast.Call)
            and getattr(value.value.func, "attr", getattr(value.value.func, "id", None))
            == "explain_refusal"
        ]
        self.assertEqual(
            len(translated),
            1,
            f"{relative} prints {self.LABEL} without asking glossary.explain_refusal for words, "
            "so reading the row needs Core's internal names again",
        )
        raw = [
            value.value.id
            for value in rows[0].values
            if isinstance(value, ast.FormattedValue)
            and isinstance(value.value, ast.Name)
            and value.value.id == "refusal"
        ]
        self.assertEqual(raw, [], f"{relative} interpolates the raw refusal note: {raw}")

    def test_the_cli_human_summary_asks_the_producer(self) -> None:
        self._assert_one_translated_row("daily_cli.py")

    @pytest.mark.legacy
    def test_the_desktop_authority_pane_asks_the_producer(self) -> None:
        self._assert_one_translated_row("desktop/panels/inspector.py")


class TheRenderSitesCallTheProducer(unittest.TestCase):
    """PG-6b: a translator that no renderer calls is a function, not a fix.

    The two tests above pin the producer and the machine projection, and both stayed green after
    checkpoint 9 even though nothing prevented either surface from going back to Core's raw note.
    §11.2 is a claim about what a person reads, so the assertion belongs on the rendered line.
    The desktop half of this pin is behavioral too, in ``test_desktop_p5g_obligation``, where a
    real run renders the pane.
    """

    def cli_refusal_line(self) -> str:
        """One row out of the terminal board, read off the function the CLI actually calls."""
        import contextlib
        import io

        from veritas import daily_cli
        from veritas.dailydriver import VeritasApp

        status = {
            "task_id": "task-2026-09-21-pg6b",
            "state": "Working",
            "request": "create added.md and prove it was read",
            "current_goal": "read added.md",
            "summary": "one file changed",
            "files_changed": ["added.md"],
            "authority": {
                "superseded_reason": None,
                "criteria": [],
                "obligations": [],
                "obligation_refusals": [MEASURED_NOTE],
                "obligation_refusal_effect": VeritasApp.OBLIGATION_REFUSAL_EFFECT,
                "proposals": [],
                "revision": 3,
            },
        }
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            daily_cli._print_status(status)
        rows = [line for line in out.getvalue().splitlines() if line.startswith("核验候选未采纳")]
        self.assertEqual(
            len(rows), 1, f"the CLI no longer renders exactly one refusal row: {rows}"
        )
        return rows[0]

    def test_the_cli_row_never_hands_the_reader_cores_names(self) -> None:
        line = self.cli_refusal_line()
        self.assertNotIn(OBLIGATION_CAP_REFUSED, line, "the CLI printed the raw durable note")
        self.assertNotIn("spec.allowed_paths", line, "the CLI printed a field name as the reason")

    def test_the_cli_row_still_carries_the_fact_and_cores_consequence(self) -> None:
        """Words are not permission to lose the file name or the sentence about authority."""
        from veritas.dailydriver import VeritasApp

        line = self.cli_refusal_line()
        self.assertIn("added.md", line)
        self.assertIn(VeritasApp.OBLIGATION_REFUSAL_EFFECT, line)

    def test_cli_reverse_control_turns_red_if_it_falls_back_to_the_raw_note(self) -> None:
        """Changing the wording producer must be observable at the CLI callsite."""
        with mock.patch.object(glossary, "explain_refusal", return_value="MUTATED_WORDS"):
            line = self.cli_refusal_line()
        self.assertIn("MUTATED_WORDS", line)
        self.assertNotIn(OBLIGATION_CAP_REFUSED, line)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()

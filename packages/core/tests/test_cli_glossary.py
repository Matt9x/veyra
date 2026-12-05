r"""User-facing help is Chinese-first, and the words come from one table (04 §3, §3.1).

Why this file exists
--------------------
A verification-first agent lives or dies on four distinctions that English renders
loosely: 判据 vs 要求, 证据 vs 结论, 完成 vs 完成声明, 证据不足 vs 失败. The help text is
where a new user learns which word means which, so the vocabulary is a contract, not
copy -- and 04 §3.1 rules it explicitly (one word per thing, ``工作区`` yields to ``项目``,
``gate`` stays internal and shows as ``检查项``).

Checks read the strings argparse was *given*, not the text argparse renders: rendering
wraps at COLUMNS, so a line-based reader would fail on a long help string for reasons
that have nothing to do with vocabulary. The rendered form is still checked, but only
for properties that survive wrapping (a word is present or it is not).

Scope, stated so the gap is visible: this covers the parser description, the epilog and
every subcommand line. Per-*argument* help is still largely English (``--jsonl`` and the
rest predates this table), and migrating it is a separate work package, not a rule this
file can claim is already held.

> **2026-09-22 (ADR-0034 D3, P5-H).** The sentence above was true of the *vocabulary*, but
> the walker had a second, undeclared hole: it never descended into subparsers, so a
> subcommand's ``--flag`` help was invisible even to the retired-word check. Two reachable
> strings were passing while the docstring implied arguments were covered
> (``run --repo`` on both CLIs said 工作区, which §3.1 retired for 项目). The walker is now
> recursive and the retired-word check reads declared strings, not only the top-level
> rendering -- see ``test_a_retired_synonym_in_a_subcommand_argument_is_caught``.
"""

from __future__ import annotations

import argparse
import pytest
import re
import unittest

from veritas import cli as veritas_cli
from veritas import daily_cli
from veritas import glossary

CJK = re.compile(r"[\u4e00-\u9fff]")
LATIN_WORD = re.compile(r"[A-Za-z]{3,}")
INTERNAL_GATE = re.compile(r"\bgates?\b", re.IGNORECASE)


def live_parsers() -> tuple:
    """Fresh parsers per test: the plant-the-defect case mutates one, and a parser
    built once at import time would carry that defect into whichever test ran next."""
    return (veritas_cli._parser(), daily_cli._parser())


def command_helps(parser) -> dict[str, str]:
    """Each subcommand's declared help, as argparse was given it."""
    found: dict[str, str] = {}
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for choice in action._choices_actions:
                found[choice.dest] = choice.help or ""
    if not found:
        raise AssertionError(
            f"{parser.prog} exposes no subcommand help: this check would pass vacuously"
        )
    return found


def argument_helps(parser, prefix: str = "") -> dict[str, str]:
    """Every --flag help the parser declares, INCLUDING the subcommands'.

    argparse stores a flag's help twice (once on the option strings, once in the
    usage line), so values are collected as a list of the strings themselves.

    The recursion is the point. An earlier version of this walker stayed at the top
    level, so `run --repo`'s help -- which a user reaches with `veritas run --help` --
    was invisible to every check in this file while the docstring claimed per-argument
    coverage. Keys are qualified ("run/--repo") so a failure names the reachable
    command, not just the flag.
    """
    collected: dict[str, str] = {}
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for choice in action._choices_actions:
                subparser = action._name_parser_map.get(choice.dest)
                if subparser is not None:
                    collected.update(argument_helps(subparser, f"{prefix}{choice.dest}/"))
            continue
        key = "/".join(action.option_strings) or action.dest
        collected[f"{prefix}{key}"] = action.help or ""
    return collected


def declared_helps(parser) -> dict[str, str]:
    """Every help string argparse was GIVEN: description, subcommands, all arguments."""
    surfaces: dict[str, str] = {"description": parser.description or ""}
    surfaces.update({f"command {c}": h for c, h in command_helps(parser).items()})
    surfaces.update({f"flag {f}": h for f, h in argument_helps(parser).items()})
    return surfaces


def bilingual_defects(text: str) -> list[str]:
    """What the Chinese-first-with-English-gloss rule finds wrong with one string.

    A list rather than a boolean so a failure names the missing half instead of
    saying "not bilingual".
    """
    stripped = text.strip()
    defects: list[str] = []
    if not stripped:
        return ["empty"]
    if not CJK.search(stripped):
        defects.append("no Chinese")
    if not CJK.match(stripped):
        defects.append("Chinese is not first")
    if "/" not in stripped:
        defects.append("no English gloss after '/'")
    elif not LATIN_WORD.search(stripped.split("/", 1)[1]):
        defects.append("the half after '/' is not English")
    return defects


class BilingualCommandHelpTests(unittest.TestCase):
    def test_every_subcommand_is_described_chinese_first(self):
        for parser in live_parsers():
            for command, help_text in command_helps(parser).items():
                self.assertEqual(
                    bilingual_defects(help_text),
                    [],
                    f"{parser.prog} {command}: {help_text!r}",
                )

    def test_the_parser_description_is_described_chinese_first(self):
        """The first line a user reads carries the product's own definition of itself."""
        for parser in live_parsers():
            self.assertEqual(
                bilingual_defects(parser.description or ""),
                [],
                f"{parser.prog} description",
            )

    @pytest.mark.legacy
    def test_the_exit_codes_a_caller_branches_on_are_stated(self):
        """The fail-closed outcomes must be stated as NUMBERS, not prose -- for each code
        this surface can actually return. The approval code belongs to `veritas` alone:
        P5-D measured that it is produced only from a permission-profile PROMPT, which this
        host's daily surface cannot install. The reachability derivation lives in the P5-C
        vocabulary guard and is re-used here, not copied.
        """
        from tests.test_p5c_cli_contract import TheExitVocabularyIsOwnedByItsProducers
        from veritas import application

        guard = TheExitVocabularyIsOwnedByItsProducers()
        # P6-B moved `prog` off a literal and onto command_identity, so the pairing from prog to
        # module has to be derived from the same packaging metadata the authority reads. The
        # hand-typed {"veritas": cli, "veritas-daily": daily_cli} map was a copy of a display
        # string, and it went red on Wave 37 for exactly that reason: the canonical fallback name
        # was not in the dict. Deriving it also makes the alias-equivalence claim bite here --
        # `zonghe` and `veritas` resolve to one module object, so the guard is asked the same two
        # questions about the same module whichever name the run was launched by.
        import importlib

        from veritas import command_identity

        modules = {
            name: importlib.import_module(target.partition(":")[0])
            for name, target in command_identity.declared_scripts().items()
        }
        for parser in live_parsers():
            rendered = parser.format_help()
            self.assertIn("退出码", rendered, f"{parser.prog} states no exit codes")
            self.assertIn(parser.prog, modules, f"no module named for {parser.prog}")
            module = modules[parser.prog]
            codes = {
                str(code)
                for code, _label in application.exit_vocabulary(
                    includes_environment_verdict=guard.surface_certifies(module),
                    includes_approval_verdict=guard.installs_a_profile(module),
                )
            }
            for code in sorted(codes, key=int):
                self.assertRegex(
                    rendered,
                    rf"\b{code}\b",
                    f"{parser.prog} documents no exit code {code}",
                )


class InternalVocabularyTests(unittest.TestCase):
    def test_no_retired_synonym_appears_in_help(self):
        """Checked on BOTH surfaces: what argparse renders at the top level, and every
        string it was given -- because a retired word sitting in a subcommand's flag help
        is reachable by a user and invisible to ``format_help()``."""
        for parser in live_parsers():
            rendered = parser.format_help()
            declared = declared_helps(parser)
            for retired, replacement in glossary.FORBIDDEN_IN_USER_HELP.items():
                self.assertNotIn(
                    retired,
                    rendered,
                    f"{parser.prog} uses {retired!r}, which 04 §3.1 retired for {replacement}",
                )
                for where, text in declared.items():
                    self.assertNotIn(
                        retired,
                        text,
                        f"{parser.prog} {where} uses {retired!r}, "
                        f"which 04 §3.1 retired for {replacement}",
                    )

    def test_the_gate_word_is_not_used_to_name_a_check(self):
        """``gate`` may appear exactly once per parser, in the sentence that says it
        is internal. Anywhere else it has become the user's word for a check, which is
        the substitution 04 §3.1 forbids."""
        for parser in live_parsers():
            for where, text in declared_helps(parser).items():
                self.assertFalse(
                    INTERNAL_GATE.search(text),
                    f"{parser.prog} {where} calls a check a 'gate': {text!r}",
                )

    def test_the_epilog_tells_the_reader_which_word_is_internal(self):
        """The one place the internal word is allowed is the place that retires it."""
        note = veritas_cli._parser().epilog or ""
        self.assertTrue(INTERNAL_GATE.search(note), "the disambiguation note disappeared")
        self.assertIn(glossary.zh("check"), note, "the note does not give the user word")

    def test_a_monolingual_or_gate_wording_is_refused_by_the_checker(self):
        """Negative controls on this file's own rules: without them every assertion
        above could pass because the checker stopped noticing."""
        cases = [
            ("start a new task", ["no Chinese", "Chinese is not first", "no English gloss after '/'"]),
            ("开始一个新任务", ["no English gloss after '/'"]),
            ("开始一个新任务 / ", ["the half after '/' is not English"]),
            ("/ start a new task", ["no Chinese", "Chinese is not first"]),
            ("", ["empty"]),
        ]
        for text, expected in cases:
            self.assertEqual(
                bilingual_defects(text),
                expected,
                f"the checker mis-reads {text!r}: it must report exactly {expected}",
            )
        self.assertTrue(INTERNAL_GATE.search("shows every gate status"))
        self.assertFalse(INTERNAL_GATE.search("a aggregate obligation"), "word boundary lost")

    def test_a_retired_synonym_in_a_subcommand_argument_is_caught(self):
        """The reverse control for the coverage hole this file used to have.

        A retired word planted in a SUBCOMMAND's flag help must be caught by the
        declared-string check, and must NOT be caught by the top-level rendering --
        if both say the same thing, one of them has stopped looking. Asserting the
        rendered form misses it is what makes this a real widening rather than a
        renamed one.
        """
        parser = veritas_cli._parser()
        repo_help = argument_helps(parser).get("run/--repo")
        self.assertIsNotNone(repo_help, "the walker no longer reaches `run --repo`")

        self._set_flag_help(parser, "run", "--repo", "要操作的工作区 / the workspace to act on")
        rendered = parser.format_help()
        self.assertNotIn(
            "工作区",
            rendered,
            "the rendered top level now carries subcommand flag help, so this control "
            "no longer proves the hole it was written for -- re-derive it",
        )
        caught = [
            where
            for where, text in declared_helps(parser).items()
            for retired in glossary.FORBIDDEN_IN_USER_HELP
            if retired in text
        ]
        self.assertTrue(caught, "the declared-string check did not see a planted retired word")
        self.assertTrue(any("run/--repo" in where for where in caught), f"wrong site blamed: {caught}")

    @staticmethod
    def _set_flag_help(parser, command: str, option: str, value: str) -> None:
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                subparser = action._name_parser_map[command]
                for sub_action in subparser._actions:
                    if option in sub_action.option_strings:
                        sub_action.help = value
                        return
        raise AssertionError(f"{command} {option} not found: this control is planted at the wrong site")

    def test_the_help_surface_would_be_caught_if_it_regressed(self):
        """Plant the defect in a live parser and require the checker to see it."""
        parser = daily_cli._parser()
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                action._choices_actions[0].help = "verify a task against its criteria"
        with self.assertRaises(AssertionError) as caught:
            for command, help_text in command_helps(parser).items():
                defects = bilingual_defects(help_text)
                if defects:
                    raise AssertionError(f"{command}: {defects}")
        self.assertIn("no Chinese", str(caught.exception))


class GlossaryShapeTests(unittest.TestCase):
    """The table itself, because a vocabulary that is not checkable is a suggestion."""

    def test_every_term_has_both_halves_and_no_empty_string(self):
        for term, (chinese, english) in glossary.TERMS.items():
            self.assertTrue(CJK.search(chinese), f"{term}: the primary word is not Chinese")
            self.assertTrue(english.strip(), f"{term}: no English gloss")
            self.assertNotEqual(chinese, english, f"{term}: the two halves are identical")

    def test_the_distinction_that_caught_a_real_defect_is_present(self):
        """完成 (Core's terminal state) and 完成声明 (the executor's own claim) are not
        one word, and 证据不足 is not filed under 失败. Collapsing either pair was a real
        defect class, so the table has to carry both words to be worth importing."""
        done, claim = glossary.zh("done"), glossary.pair("claim")
        self.assertNotEqual(done, glossary.TERMS["claim"][0])
        self.assertIn(done, claim, "完成声明 does not contain 完成: the reader cannot see the relation")
        self.assertNotEqual(glossary.zh("insufficient"), glossary.zh("failed"))
        self.assertNotEqual(glossary.zh("evidence"), glossary.zh("verification"))

    def test_describe_lists_the_pairs_in_order(self):
        line = glossary.describe("criterion", "evidence")
        self.assertEqual(
            line,
            "术语 terms: 判据 criterion、证据 evidence",
            "a renamed pair should fail loudly: silently changing user words is how drift starts",
        )

    def test_a_retired_synonym_maps_to_a_word_the_table_actually_uses(self):
        """A replacement word that is not in the table would send the reader to a third
        term, which is the drift this whole file is trying to stop."""
        live = {chinese for chinese, _ in glossary.TERMS.values()}
        for retired, replacement in glossary.FORBIDDEN_IN_USER_HELP.items():
            self.assertIn(
                replacement,
                live,
                f"{retired!r} is retired in favour of {replacement!r}, which the table does not define",
            )


if __name__ == "__main__":
    unittest.main()

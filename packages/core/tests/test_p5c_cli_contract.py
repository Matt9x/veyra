"""P5-C: the CLI's help text must say what the code actually does.

§7.1 of the P5 objective forbids translating a stale string into two languages, so
every assertion here compares a promise against its producer -- the rule verifier,
the execution layer's own signature, the budget model, the provider registry --
rather than against another string. A guard that only re-reads help would pass on
a well-phrased lie.

Two of these options carried a promise the code does not keep. ``--allowed-path``
said "restrict work to this path"; the execution layer never reads it, and the
scope is decided afterwards by :class:`RuleVerifier`. ``--budget-override`` fed an
unvalidated ``int()`` straight into the spec assembly, so a typo produced a
traceback instead of an exit code.
"""

from __future__ import annotations

import contextlib
import importlib
import inspect
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from veritas import cli as entrypoint_cli
from veritas.contracts import Budget
from veritas.daily_cli import _budget_overrides, _parser, _refuse_displaced_spec_file
from veritas.daily_cli import main as daily_main
from veritas.dailydriver import UnknownTaskError, VeritasApp
from veritas.provider import ENV_PROVIDER_PROFILES
from veritas.tools import ToolRuntime
from veritas.verifier import RuleVerifier

SRC_ROOT = str(Path(__file__).resolve().parents[1] / "src")

#: The option strings a user can type, keyed ``"<subcommand> --option"`` for
#: subcommand options and bare for the global ones. ``--repo`` and ``--task-id``
#: are generated for every subcommand, so they are namespaced by command.
def option_actions(parser):
    found = {}
    for action in parser._actions:
        for option in action.option_strings:
            if option.startswith("--"):
                found[option] = action
    for name, subparser in parser._subparsers._group_actions[0].choices.items():
        for action in subparser._actions:
            for option in action.option_strings:
                if option.startswith("--"):
                    found[f"{name} {option}"] = action
    return found


ACTIONS = option_actions(_parser())

#: The exact string P5-C removed. Kept here so the guard is armed against it: if
#: the check below cannot tell this from the replacement, it proves nothing.
STALE_SCOPE_HELP = "restrict work to this path (repeatable; default: whole repo)"

#: Options whose help is a contract about what the agent may do or change.
AUTHORITY_RELEVANT = (
    "run --allowed-path",
    "run --must-not-modify",
    "run --success",
    "run --verify-command",
    "run --spec-file",
    "run --budget-override",
    "run --read-only",
    "run --allow-commands",
    "--read-only",
    "--allow-commands",
    "accept --proposal",
    "accept --expected-revision",
)


def states_scope_mechanism(text: str) -> bool:
    """True only if the string names both halves of what a scope really does.

    A path scope is decided at verification by :class:`RuleVerifier` and is never read
    by the execution layer at write time. Help that states only one of the two leaves
    the user with the wrong promise -- which is what the removed string did.
    """
    lowered = text.lower()
    return "verif" in lowered and "write time" in lowered


def has_chinese(text: str) -> bool:
    return any("一" <= char <= "鿿" for char in text)


class ScopeHelpMatchesTheVerifier(unittest.TestCase):
    def test_a_path_outside_the_scope_is_the_verifier_that_says_so(self):
        self.assertEqual(
            RuleVerifier._unsafe_path_reason("docs/notes.md", ["src"]),
            "change is outside allowed_paths",
        )

    def test_the_execution_layer_never_sees_the_scope(self):
        authority = set(inspect.signature(ToolRuntime).parameters)
        self.assertNotIn("allowed_paths", authority)
        # Non-vacuous: the runtime does own the two switches the help defers to.
        self.assertTrue({"allow_writes", "allow_commands"} <= authority, sorted(authority))

    def test_both_scope_options_say_decided_at_verification_not_at_write_time(self):
        measured = [ACTIONS[key] for key in ("run --allowed-path", "run --must-not-modify")]
        self.assertEqual(len(measured), 2)
        for action in measured:
            self.assertTrue(states_scope_mechanism(action.help), action.help)
            self.assertTrue(has_chinese(action.help), action.help)

    def test_the_negative_control_rejects_the_string_it_replaced(self):
        self.assertFalse(states_scope_mechanism(STALE_SCOPE_HELP))


class BudgetOverrideIsRefusedNotCrashed(unittest.TestCase):
    def refuse(self, *items):
        streamed = io.StringIO()
        with contextlib.redirect_stderr(streamed), self.assertRaises(SystemExit) as stop:
            _budget_overrides(list(items))
        return stop.exception.code, streamed.getvalue()

    def test_valid_overrides_survive_as_integers(self):
        self.assertEqual(
            _budget_overrides(["max_tool_calls=5", " max_repair_cycles = 0 "]),
            {"max_tool_calls": 5, "max_repair_cycles": 0},
        )

    def test_an_unknown_key_exits_2_with_the_item_named(self):
        code, message = self.refuse("max_tool_callz=5")
        self.assertEqual(code, 2)
        self.assertIn("max_tool_callz=5", message)

    def test_a_non_integer_value_exits_2_instead_of_tracing_back(self):
        code, message = self.refuse("max_tool_calls=many")
        self.assertEqual(code, 2)
        self.assertIn("integer", message)

    def test_a_value_the_budget_model_refuses_exits_2(self):
        code, message = self.refuse("max_tool_calls=0")
        self.assertEqual(code, 2)
        self.assertNotEqual(message, "")

    def test_a_value_without_a_separator_exits_2(self):
        self.assertEqual(self.refuse("max_tool_calls")[0], 2)

    def test_the_keys_the_help_advertises_are_the_keys_the_model_has(self):
        help_text = ACTIONS["run --budget-override"].help
        self.assertTrue(Budget.model_fields)
        for name in Budget.model_fields:
            self.assertIn(name, help_text)

    def test_the_negative_control_holds_a_key_the_model_dropped(self):
        self.assertNotIn("max_tool_callz", Budget.model_fields)
        code, _ = self.refuse("max_tool_callz=5")
        self.assertEqual(code, 2)


class ProviderProfileIsAClosedSet(unittest.TestCase):
    def test_the_advertised_choices_are_the_registry_it_self_reports(self):
        advertised = set(ACTIONS["run --provider-profile"].choices)
        self.assertEqual(advertised, {"auto", *ENV_PROVIDER_PROFILES})
        self.assertEqual(set(ACTIONS["resume --provider-profile"].choices), advertised)

    def test_a_typo_is_refused_at_parse_time_not_mid_run(self):
        streamed = io.StringIO()
        with contextlib.redirect_stderr(streamed), self.assertRaises(SystemExit) as stop:
            _parser().parse_args(["run", "--repo", ".", "--provider-profile", "sensenov"])
        self.assertEqual(stop.exception.code, 2)
        self.assertIn("invalid choice", streamed.getvalue())


#: The census proper: what a user can type, minus argparse's own ``--help``, which is
#: generated machinery rather than a promise this product makes.
OPTIONS = {key: action for key, action in ACTIONS.items() if not key.endswith("--help")}


class AuthorityRelevantOptionsAreDocumented(unittest.TestCase):
    def test_the_census_measured_something(self):
        self.assertTrue(OPTIONS)
        self.assertTrue(AUTHORITY_RELEVANT)

    def test_every_authority_relevant_option_carries_help(self):
        missing = [key for key in AUTHORITY_RELEVANT if not OPTIONS[key].help]
        self.assertEqual(missing, [])

    def test_the_negative_control_arms_the_walk_not_the_string(self):
        # The census is only evidence if the walk reaches every declaration site. ``--repo``
        # is declared on nine subcommands and ``--read-only`` exists twice (globally and on
        # ``run``), so a walk that flattened names or missed subcommands would report a
        # census that was never measured; counting argparse's generated ``--help`` would
        # inflate it. Both failures are pinned here rather than assumed absent.
        self.assertIn("--read-only", OPTIONS)
        self.assertIn("run --read-only", OPTIONS)
        self.assertNotIn("--help", OPTIONS)
        self.assertNotIn("run --help", OPTIONS)
        # 10 since G4 (ADR-0056): the `title` verb carries --repo like its siblings
        self.assertEqual(sum(1 for key in OPTIONS if key.endswith(" --repo")), 11)


#: Both entry points are user-facing, so §7.1 covers both, and both are walked the same way:
#: argparse's generated ``--help`` is machinery, not a promise the product makes. The counts
#: are what the live parsers expose at this HEAD; a flag added without help changes one and
#: has to be answered for rather than skipped.
def typed_options(parser):
    return {key: action for key, action in option_actions(parser).items() if not key.endswith("--help")}


SURFACES = {"veritas-daily": typed_options(_parser()), "veritas": typed_options(entrypoint_cli._parser())}
#: `veritas` was 20 until P5-D PD-1: `veritas run` could state commands but not writes, so
#: the level named read-only was unreachable there. `--read-only` answers that with the flag
#: `veritas-daily` already had, and the re-measured count is 21.
#: 23 after P5-G PG-3: `run --json` and `demo --json`, the explicit machine surface for the
#: result object that used to be what the human surface printed.
#: 49 after G4 (ADR-0063): the `search` verb -- a literal, case-insensitive scan over one
#: task's durable typed events (no ranking, no second index).
#: 44 after G4 (ADR-0056): the `title` verb (read + `--set` rename). A display title is
#: client-visible metadata with named sources; the caps live on the app (ADR-0056).
#: 24 after PHASE A: `run --provider-protocol {v1,v2}`. The wire contract became a stated
#: input instead of an inherited default, which is what makes the v1/v2 stacks comparable
#: without editing code. The default stays v1 -- see the note in `runner.py` on why the
#: flip to v2 was measured and withdrawn (v2 cannot express a finish proposal).
CENSUS = {"veritas-daily": 49, "veritas": 24}


class HumanSurfaceLeadsWithChinese(unittest.TestCase):
    """§7.1 closure on both CLI surfaces: every typed option explains itself in Chinese first.

    The count is the measurement, not a target -- a guard over an empty or half-populated
    walk is theatre.
    """

    def test_no_option_is_left_without_help(self):
        for surface, options in SURFACES.items():
            with self.subTest(surface=surface):
                self.assertEqual([key for key, action in options.items() if not action.help], [])

    def test_no_option_is_left_english_only(self):
        for surface, options in SURFACES.items():
            with self.subTest(surface=surface):
                self.assertEqual(
                    [key for key, action in options.items() if not has_chinese(action.help or "")],
                    [],
                )

    def test_the_census_sizes_are_the_measured_ones(self):
        self.assertEqual({key: len(value) for key, value in SURFACES.items()}, CENSUS)

    def test_the_closed_provider_set_is_read_from_its_registry(self):
        # Three options offer a provider profile: two on the daily surface, one here. If any
        # listed the names by hand, that list would be a second copy of the truth
        # `veritas.provider` owns and would rot the moment a profile was added -- which is how
        # the old `veritas` string read ("auto detects AGNES, then SENSENOVA, ...").
        sites = (
            (SURFACES["veritas-daily"], "run --provider-profile"),
            (SURFACES["veritas-daily"], "resume --provider-profile"),
            (SURFACES["veritas"], "run --provider-profile"),
        )
        expected = ("auto", *sorted(ENV_PROVIDER_PROFILES))
        for options, key in sites:
            with self.subTest(option=key):
                self.assertEqual(tuple(options[key].choices), expected)
                for name in ENV_PROVIDER_PROFILES:
                    self.assertIn(name, options[key].help)


class SpecFileDisplacesNothingQuietly(unittest.TestCase):
    """``--spec-file`` IS the task, so five flags' values would be dropped on the floor.

    ``VeritasApp.run_task`` builds its spec from the file alone on that path: the criteria,
    checks, path scope and budget assembled from flags are never applied. The surface used
    to accept ``--budget-override max_tool_calls=5`` beside a spec file and start the task
    on the file's budget -- a run that looked like the one asked for. Two flags ARE honoured
    there, so the guard refuses exactly five and the control below says so.
    """

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        self.spec = self.root / "spec.json"
        self.spec.write_text(
            json.dumps(
                {
                    "task_id": "t",
                    "repo_root": str(self.root),
                    "request": "do the thing",
                    "success_conditions": [
                        {"criterion_id": "C1", "description": "d", "evidence_method": "read_file"}
                    ],
                }
            ),
            encoding="utf-8",
        )

    def _args(self, *extra):
        return _parser().parse_args(
            ["run", "--repo", str(self.root), "--spec-file", str(self.spec), *extra]
        )

    def test_every_displaced_flag_is_refused_and_named(self):
        for flag, value in (
            ("--success", "criterion text"),
            ("--verify-command", "pytest -q"),
            ("--allowed-path", "src"),
            ("--must-not-modify", "docs"),
            ("--budget-override", "max_tool_calls=5"),
        ):
            with self.subTest(flag=flag):
                streamed = io.StringIO()
                with self.assertRaises(SystemExit) as refused:
                    with contextlib.redirect_stderr(streamed):
                        _refuse_displaced_spec_file(self._args(flag, value))
                self.assertEqual(2, refused.exception.code)
                self.assertIn(flag, streamed.getvalue())
                self.assertIn("--spec-file", streamed.getvalue())

    def test_the_two_honoured_flags_are_not_refused(self):
        # ``--subgoal`` reaches the controller on both paths and ``--request`` is read when
        # the file omits it. Refusing either would be the surface inventing a restriction.
        _refuse_displaced_spec_file(self._args("--subgoal", "step one"))
        _refuse_displaced_spec_file(self._args("--request", "do the thing"))

    def test_without_a_spec_file_those_same_flags_are_accepted(self):
        # The discriminator: the refusal is about the combination, not about the flags.
        _refuse_displaced_spec_file(
            _parser().parse_args(
                ["run", "--repo", str(self.root), "--success", "d",
                 "--budget-override", "max_tool_calls=5"]
            )
        )

    def test_the_verb_exits_the_documented_generic_code_with_no_traceback(self):
        # G07/R61: the public `daily` entry point now routes `run` into the Native
        # service and refuses every legacy execution argv with the one documented
        # generic code. The promised user-visible contract is the exit code (2) and
        # no traceback; the argparse SystemExit shape belonged to the retired print
        # path, so this measures the live surface instead.
        streamed = io.StringIO()
        with contextlib.redirect_stderr(streamed):
            code = daily_main(
                ["run", "--repo", str(self.root), "--spec-file", str(self.spec),
                 "--budget-override", "max_tool_calls=5"]
            )
        self.assertEqual(2, code)
        self.assertIn("CONTRACT_UNSUPPORTED", streamed.getvalue())
        self.assertNotIn("Traceback", streamed.getvalue())


class NoTaskIsReportedNotCrashed(unittest.TestCase):
    """Six verbs used to exit 1 with a traceback that named the state store.

    A refusal has to reach the user as an exit code and a sentence: never as an
    absolute path, and never as a code outside the documented 0/2/3/4/5 set. The
    store raises a named condition rather than letting the surface infer one from
    exception text, which is the same rule P5-F states for the UI.
    """

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        subprocess.run(["git", "-C", str(self.repo), "init", "-q"], check=True)
        (self.repo / "README.md").write_text("hi", encoding="utf-8")
        self.meta = self.root / "meta"
        self.app = VeritasApp(self.repo, meta_root=self.meta)

    def test_an_empty_workspace_refuses_without_naming_a_path(self):
        with self.assertRaises(UnknownTaskError) as refused:
            self.app.status()
        self.assertNotIn(str(self.meta), str(refused.exception))
        # Existing catchers of the OS error keep working: this is a widening, not a rename.
        self.assertIsInstance(refused.exception, FileNotFoundError)

    def test_an_unknown_id_refuses_and_materialises_no_task_directory(self):
        with self.assertRaises(UnknownTaskError):
            self.app.status("task-never-ran")
        self.assertFalse((self.meta / "task-never-ran").exists())

    def test_the_negative_control_tells_a_refusal_from_a_creation(self):
        # ``_task_dir`` is the write path and still creates; if the guard above could
        # not tell the two apart it would be passing for the wrong reason.
        self.app._task_dir("task-created")
        self.assertTrue((self.meta / "task-created").is_dir())
        with self.assertRaises(UnknownTaskError):
            self.app._resolve("task-never-ran")

    def test_the_cli_answers_the_documented_generic_error_not_a_traceback(self):
        streamed = io.StringIO()
        with contextlib.redirect_stderr(streamed):
            code = daily_main(["status", "--repo", str(self.repo)])
        self.assertEqual(code, 2)
        self.assertNotIn(str(self.root), streamed.getvalue())
        self.assertNotIn("Traceback", streamed.getvalue())


class StreamsSurviveAGBKConsole(unittest.TestCase):
    """C-6: a piped child on this host defaults to cp936, which has no U+2713.

    The machine surfaces serialize with ``ensure_ascii=False``, so one check mark in a
    verification report ended the events stream with a ``UnicodeEncodeError`` at exit
    1 -- a working run destroyed by the act of reporting it. The child's encoding is
    pinned with ``PYTHONIOENCODING`` so this measures the same thing on a host whose
    default would otherwise hide the defect.
    """

    PROBE = {"kind": "verification", "text": "判据 done ✓ \U0001f680"}

    def child(self, body, io_encoding):
        env = dict(os.environ, PYTHONIOENCODING=io_encoding)
        code = "import sys; sys.path.insert(0, %r)\n%s" % (SRC_ROOT, body)
        return subprocess.run([sys.executable, "-c", code], capture_output=True, env=env)

    def test_without_configuration_a_check_mark_kills_the_stream(self):
        result = self.child(
            "from veritas.application import emit_jsonl_record\nemit_jsonl_record(%r)" % self.PROBE,
            "gbk",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"UnicodeEncodeError", result.stderr)

    def test_the_entry_point_configuration_lets_the_same_line_through_as_utf8(self):
        result = self.child(
            "from veritas.prerequisites import configure_stdio\n"
            "from veritas.application import emit_jsonl_record\n"
            "configure_stdio()\nemit_jsonl_record(%r)" % self.PROBE,
            "gbk",
        )
        self.assertEqual(result.returncode, 0, result.stderr[-400:])
        import json

        self.assertEqual(json.loads(result.stdout.decode("utf-8"))["text"], self.PROBE["text"])

    def test_the_daily_entry_point_refusal_reaches_the_console_as_utf8(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        repo = root / "repo"
        repo.mkdir()
        quiet = dict(os.environ, PYTHONIOENCODING="utf-8")
        subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True, env=quiet)
        (repo / "README.md").write_text("hi", encoding="utf-8")
        for step in (["add", "-A"], ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "init"]):
            subprocess.run(["git", "-C", str(repo), *step], check=True, env=quiet)
        result = self.child(
            "from veritas.daily_cli import main\nsys.exit(main(['status', '--repo', %r]))" % str(repo),
            "gbk",
        )
        self.assertEqual(result.returncode, 2)
        decoded = result.stderr.decode("utf-8")
        self.assertIn("找不到任务", decoded)
        self.assertNotIn("Traceback", decoded)

    def test_both_product_entry_points_configure_before_any_output(self):
        # The first call that can write: parsing prints --help and --version output and
        # reports argparse errors, and dispatch prints everything else. Configuring after
        # either of them would leave the stream in the console's codepage.
        for entry in (daily_main, entrypoint_cli.main):
            source = inspect.getsource(entry)
            self.assertIn("configure_stdio()", source, entry.__qualname__)
            writes = []
            for token in ("parse_args(", "_dispatch(", "print("):
                position = source.find(token)
                if position != -1:
                    writes.append(position)
            self.assertTrue(writes, entry.__qualname__)
            self.assertLess(
                source.index("configure_stdio()"),
                min(writes),
                "%s can write before it configures" % entry.__qualname__,
            )


class MachineSurfacesCarryTheirIdentity(unittest.TestCase):
    """§7.2 and §7.3, measured through one live scripted run -- no network, no provider.

    The run ends on a question whose text carries CJK and U+2713, so the same
    measurement also shows the events stream carrying content a cp936 console cannot
    encode, the fail-closed exit code the epilog promises, and the identity each machine
    surface stamps on its own line.
    """

    QUESTION = "要用哪种问候格式？✓"

    def setUp(self):
        # G07/R61: `daily run` is retired from the public entry for production actors
        # (`PRODUCTION_ACTOR_REFUSED`). The sanctioned path that still exercises the
        # real event stream is the disposable offline fixture scope: a temporary tree
        # whose provider is explicitly bound, driven through the verb implementation
        # (`_dispatch`) with the exact same argv and the exact same assertions.
        from veritas.owner_migration import DisposableFixtureScope
        from veritas.provider import ScriptedProvider
        from veritas.contracts import ActorDecision

        self.scope = DisposableFixtureScope()
        self.addCleanup(self.scope.close)
        self.root = self.scope.root
        self.repo = self.root / "repo"
        self.repo.mkdir()
        (self.repo / "README.md").write_text("hi\n", encoding="utf-8")
        quiet = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for step in (["init", "-q"], ["add", "-A"], ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "init"]):
            subprocess.run(["git", "-C", str(self.repo), *step], check=True, **quiet)
        self.decisions = self.root / "decisions.json"
        self.decisions.write_text(
            json.dumps([{"kind": "request_input", "question": self.QUESTION}]), encoding="utf-8"
        )
        self.provider = self.scope.bind_provider(
            ScriptedProvider([ActorDecision(kind="request_input", question=self.QUESTION)]))
        self.app = VeritasApp(self.repo, meta_root=self.root / "meta",
                              provider_factory=lambda: self.provider, fixture_scope=self.scope)
        self.addCleanup(self.app.close)

    def drive(self, *extra):
        from unittest import mock
        import veritas.daily_cli as daily_cli_module

        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(daily_cli_module, "_app", lambda args: self.app), \
             mock.patch("veritas.provider.ScriptedProvider", lambda decisions: self.provider):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = daily_cli_module._dispatch(
                    ["run", "--repo", str(self.repo), "--request", "read the README",
                     "--success", "README was read", "--scripted-decisions", str(self.decisions), *extra]
                )
        return code, out.getvalue(), err.getvalue()

    def test_a_live_run_streams_valid_v1_events_and_fails_closed_as_documented(self):
        from veritas.cli import EXIT_QUESTION_REQUIRED, RECOVERY_TOKEN_PREFIX
        from veritas.events import EVENT_SCHEMA_VERSION

        code, stdout, stderr = self.drive("--jsonl")
        self.assertEqual(EXIT_QUESTION_REQUIRED, code)
        lines = [json.loads(line) for line in stdout.splitlines() if line.strip()]
        self.assertTrue(lines, "a driven run must emit a stream")
        self.assertTrue(all(line["schema_version"] == EVENT_SCHEMA_VERSION for line in lines))
        asked = [line for line in lines if line["kind"] == "QUESTION_RAISED"]
        self.assertTrue(asked, "the question must ride the stream as its own typed event")
        self.assertIn(self.QUESTION, json.dumps(asked, ensure_ascii=False))

        tokens = [ln for ln in stderr.splitlines() if ln.startswith(RECOVERY_TOKEN_PREFIX)]
        self.assertEqual(1, len(tokens), stderr)
        token = json.loads(tokens[0][len(RECOVERY_TOKEN_PREFIX):])
        self.assertEqual("QUESTION", token["obligation"])
        self.assertTrue(token["question_ids"] and token["task_id"])

    def test_the_recovery_token_stamps_its_own_contract(self):
        # It is the one machine surface an automation greps for and branches on, and it
        # had no identifier: every events line stamps schema_version, doctor --json
        # stamps veritas.environment/1, and this line said nothing about its shape.
        from veritas.application import RECOVERY_TOKEN_SCHEMA
        from veritas.cli import RECOVERY_TOKEN_PREFIX

        _, _, stderr = self.drive("--jsonl")
        line = next(ln for ln in stderr.splitlines() if ln.startswith(RECOVERY_TOKEN_PREFIX))
        token = json.loads(line[len(RECOVERY_TOKEN_PREFIX):])
        self.assertEqual(RECOVERY_TOKEN_SCHEMA, token["schema"])
        self.assertEqual("veritas.recovery/1", RECOVERY_TOKEN_SCHEMA)

    def test_no_new_exit_code_was_invented_for_the_P4_states(self):
        from veritas.cli import (
            EXIT_APPROVAL_REQUIRED,
            EXIT_OUTCOME_UNKNOWN,
            EXIT_QUESTION_REQUIRED,
        )

        codes = {0, 2, EXIT_APPROVAL_REQUIRED, EXIT_OUTCOME_UNKNOWN, EXIT_QUESTION_REQUIRED}
        self.assertEqual(5, len(codes), codes)
        # This loop guards against INVENTING a code, which is why the set above is checked
        # by size. What a surface must document is what it can RETURN: 4 needs a
        # permission-profile PROMPT and the daily installs none (P5-D measured that
        # `VeritasApp` has no channel for a profile), so `TheExitVocabularyIsOwnedByIts
        # Producers` now requires 4 to be ABSENT from this epilog. Asserting it here would
        # have two owners of one promise.
        epilog = _parser().epilog or ""
        for code in sorted(codes - {EXIT_APPROVAL_REQUIRED}):
            self.assertIn(f"{code} ", epilog, "epilog must document every code this verb returns")


class TheExitVocabularyIsOwnedByItsProducers(unittest.TestCase):
    """C-10: the two entry points advertise different code sets, and that must be a
    decision held by the code rather than two help strings that drifted apart.

    Measured at this HEAD: the environment verdict is returned in one place in the
    whole package (`veritas.cli._doctor`), while a missing prerequisite on either
    surface returns 2 (`cli.py` main, `daily_cli._dispatch`). So the sets differ
    because the verb rosters differ -- no condition maps to two codes. This class
    holds exactly that reading, and rejects a surface advertising a code it has no
    way to return just as firmly as one hiding a code its handlers do return.
    """

    #: A code a function returns, whether by its constant name or as a bare literal.
    RETURNS_ENVIRONMENT = re.compile(r"return\s+(?:EXIT_ENVIRONMENT_CANNOT_CERTIFY|9)\b")

    def returns_environment_verdict(self, obj) -> bool:
        try:
            source = inspect.getsource(obj)
        except (OSError, TypeError):  # a built-in or a generated function has no source
            return False
        return bool(self.RETURNS_ENVIRONMENT.search(source))

    def surface_certifies(self, module) -> bool:
        return any(
            self.returns_environment_verdict(obj)
            for _name, obj in inspect.getmembers(module, inspect.isfunction)
        )

    #: A surface reaches a permission-profile PROMPT only by handing a profile to the
    #: runtime it runs, and that PROMPT is the product's sole producer of exit 4. So the
    #: module's own source -- not its prose -- decides whether it may advertise 4.
    INSTALLS_PROFILE = re.compile(r"permission_profile\s*=")

    def installs_a_profile(self, module) -> bool:
        try:
            source = inspect.getsource(module)
        except OSError:  # a module built without a file has no profile to install
            return False
        return bool(self.INSTALLS_PROFILE.search(source))

    @staticmethod
    def advertised_codes(epilog: str) -> set[int]:
        line = next(
            (ln for ln in (epilog or "").splitlines() if ln.startswith("退出码 exit codes:")),
            "",
        )
        if not line:
            return set()
        codes = set()
        for part in line.split(":", 1)[1].split("·"):
            token = part.strip().split(" ", 1)[0]
            if token.isdigit():
                codes.add(int(token))
        return codes

    def violations(self, epilog: str, *, certifies: bool, installs_profile: bool = False) -> list[str]:
        """Every way this advertised vocabulary disagrees with what can be returned."""
        from veritas import application

        run_codes = {code for code, _label in application.RUN_EXIT_VOCABULARY}
        environment = application.EXIT_ENVIRONMENT_CANNOT_CERTIFY
        approval = application.EXIT_APPROVAL_REQUIRED
        expected = {code for code in run_codes if installs_profile or code != approval}
        if certifies:
            expected.add(environment)
        found = self.advertised_codes(epilog)
        problems = []
        if found - expected:
            problems.append("advertises codes no handler returns: %s" % sorted(found - expected))
        if expected - found:
            problems.append("withholds codes a handler returns: %s" % sorted(expected - found))
        derived = application.exit_vocabulary_line(
            includes_environment_verdict=certifies, includes_approval_verdict=installs_profile
        )
        if derived not in (epilog or ""):
            problems.append("not rendered from the shared vocabulary")
        return problems

    def test_a_surface_advertises_the_run_vocabulary_plus_only_what_it_can_return(self):
        from veritas import cli, daily_cli

        for module, parser in ((daily_cli, _parser()), (cli, entrypoint_cli._parser())):
            certifies = self.surface_certifies(module)
            self.assertEqual(
                [],
                self.violations(
                    parser.epilog,
                    certifies=certifies,
                    installs_profile=self.installs_a_profile(module),
                ),
                module.__name__,
            )
        # The asymmetry this phase adjudicated is real: one surface has the verb.
        self.assertTrue(self.surface_certifies(cli))
        self.assertFalse(self.surface_certifies(daily_cli))
        # And the same is true of the approval code: one surface can install a profile.
        self.assertTrue(self.installs_a_profile(cli))
        self.assertFalse(
            self.installs_a_profile(daily_cli),
            "the daily advertises 4 again -- it has no channel to a PROMPT verdict",
        )

    def test_the_environment_verdict_has_exactly_one_producer_in_the_package(self):
        found = []
        for path in sorted(Path(SRC_ROOT, "veritas").glob("*.py")):
            module = importlib.import_module("veritas." + path.stem)
            found.extend(
                "%s:%s" % (path.name, name)
                for name, obj in inspect.getmembers(module, inspect.isfunction)
                if self.returns_environment_verdict(obj)
            )
        self.assertEqual(["cli.py:_doctor"], found, found)

    def test_negative_controls_arm_the_check_not_the_string(self):
        from veritas import application

        honest = entrypoint_cli._parser().epilog
        nine = " · %d 环境不可证 environment cannot certify" % (
            application.EXIT_ENVIRONMENT_CANNOT_CERTIFY
        )
        # A surface with no certifying verb that advertises the code on its vocabulary
        # line anyway. Appended to that line, not to the epilog's tail: the promise is
        # the line, and a code hidden in prose after it is not an advertised code.
        daily_lines = (_parser().epilog or "").splitlines()
        daily_lines[0] += nine
        self.assertTrue(
            self.violations("\n".join(daily_lines), certifies=False),
            "the daily must not be allowed to promise 9",
        )
        # A copy that lost the generic code still reads plausibly.
        self.assertTrue(self.violations("退出码 exit codes: 0 完成 done · 3 需回答问题", certifies=False))
        # An epilog that dropped the vocabulary altogether cannot be called coherent.
        self.assertTrue(self.violations("veritas: see the docs", certifies=True))
        # The controls must not be arming a predicate that fails everything. This copy is
        # honest on BOTH derived dimensions: it has the certifying verb and it installs a
        # profile into the runtime it runs.
        self.assertEqual(
            [], self.violations(honest, certifies=True, installs_profile=True)
        )
        four = " · %d 需审批 approval required" % application.EXIT_APPROVAL_REQUIRED
        # The same trap as 9, one dimension over: a surface that installs no profile can
        # never reach a PROMPT verdict, so it must not keep the approval code either.
        daily_lines = (_parser().epilog or "").splitlines()
        daily_lines[0] += four
        self.assertTrue(
            self.violations("\n".join(daily_lines), certifies=False, installs_profile=False),
            "the daily must not be allowed to promise 4",
        )
        # And the reverse direction, so the predicate cannot be passing by forbidding 4
        # everywhere: a surface that CAN install a profile may not hide the code.
        cli_lines = (honest or "").splitlines()
        cli_lines[0] = cli_lines[0].replace(four, "")
        self.assertTrue(
            self.violations("\n".join(cli_lines), certifies=True, installs_profile=True),
            "veritas must not be allowed to withhold a code it can return",
        )


if __name__ == "__main__":
    unittest.main()

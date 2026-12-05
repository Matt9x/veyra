"""WP-54: one application contract, and it holds no execution authority.

Why this file exists
--------------------
The exit codes, the recovery token and the typed-event mirror were defined inside
``veritas/cli.py`` -- the module that is also the ``veritas`` entry point. So
``veritas-daily`` imported its exit semantics from a sibling CLI, the desktop could not
reuse the classification without importing an argument parser, and each entry point
carried its own copy of the run tail. Copies drift: the bug only appears in whichever
entry point nobody tested.

These tests pin the properties that make the extraction real rather than cosmetic:
the contract has exactly one definition site, no entry point re-implements its tail,
the shared module cannot reach the DONE authority, and the behaviour is unchanged --
including the case that matters most, that ``DONE`` outranks any obligation.
"""

from __future__ import annotations

import ast
import contextlib
import io
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "veritas"


def source(name: str) -> str:
    return (SRC / name).read_text(encoding="utf-8")


def imported_modules(name: str) -> set[str]:
    tree = ast.parse(source(name))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
        elif isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
    return found


class ContractHasOneHomeTests(unittest.TestCase):
    def test_the_contract_is_defined_in_application_not_in_an_entry_point(self):
        from veritas import application

        for name in ("classify_exit", "build_recovery_token", "finish_run", "read_typed_envelopes"):
            self.assertEqual(getattr(application, name).__module__, "veritas.application", name)

    def test_no_function_in_the_contract_is_defined_twice_under_src(self):
        # The negative control for "extraction" that leaves the old copy behind: two
        # definitions means the entry points can still disagree, silently.
        for name in ("classify_exit", "build_recovery_token", "emit_recovery_token", "write_jsonl_stream", "finish_run"):
            definitions = []
            for path in sorted(SRC.rglob("*.py")):
                for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
                        definitions.append(path.name)
            self.assertEqual(definitions, ["application.py"], f"{name} is defined in {definitions}")

    def test_daily_cli_no_longer_imports_its_contract_from_the_other_cli(self):
        self.assertNotIn("cli", imported_modules("daily_cli.py"), "daily_cli still depends on a sibling entry point")
        self.assertIn("application", imported_modules("daily_cli.py"))

    def test_both_run_tails_come_from_the_shared_function(self):
        for name in ("cli.py", "daily_cli.py"):
            text = source(name)
            self.assertIn("finish_run(", text, f"{name} still hand-rolls the run tail")
            self.assertNotIn(
                "classify_exit(result",
                text,
                f"{name} classifies the exit itself again -- the copy this package removed",
            )


class SharedModuleHoldsNoAuthorityTests(unittest.TestCase):
    """Rendering and classifying are not running, and must not be able to become so."""

    FORBIDDEN_IMPORTS = {"runner", "verifier", "state", "dailydriver", "oracle"}

    def test_application_does_not_import_the_execution_or_verdict_layers(self):
        modules = {m.rsplit(".", 1)[-1] for m in imported_modules("application.py")}
        self.assertEqual(
            modules & self.FORBIDDEN_IMPORTS, set(),
            f"the shared contract reached into {modules & self.FORBIDDEN_IMPORTS}",
        )

    def test_application_never_calls_finish_authorize_or_verify(self):
        tree = ast.parse(source("application.py"))
        called = {node.func.attr for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)}
        for forbidden in ("finish", "authorize", "verify", "run"):
            self.assertNotIn(forbidden, called, f"application.py calls .{forbidden}() -- a new path to a verdict")

    def test_the_only_done_producer_is_still_the_single_state_finish_call(self):
        sites = []
        for path in sorted(SRC.rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            for line in text.splitlines():
                if "state.finish()" in line:
                    sites.append(path.name)
        self.assertEqual(sites, ["runner.py"], "a second call to the DONE authority appeared")

    def test_the_long_task_done_write_is_a_projection_guarded_by_the_same_phase(self):
        # runner.py also writes task_status "DONE" into the persisted long-task state.
        # That is legitimate only because it is conditioned on Phase.DONE, i.e. it
        # mirrors the one verdict instead of making a second one.
        text = source("runner.py")
        window = text[text.index("if state.phase == Phase.DONE:") :][:160]
        self.assertIn('self.long_task.finish("DONE")', window)


class ExitContractBehaviourTests(unittest.TestCase):
    """The extraction must not change a single outcome."""

    class Result:
        def __init__(self, terminal_status="DONE", task_id="t1", run_id="r1"):
            self.terminal_status = terminal_status
            self.task_id = task_id
            self.run_id = run_id

    def setUp(self):
        from veritas import application

        self.application = application

    def token(self, obligation):
        return {"token_version": "v1", "obligation": obligation, "task_id": "t1", "run_id": "r1"}

    def test_done_outranks_every_obligation(self):
        for obligation in ("QUESTION", "APPROVAL", "OUTCOME_UNKNOWN"):
            self.assertEqual(
                self.application.classify_exit(self.Result("DONE"), self.token(obligation), fail_closed=True),
                0,
                f"{obligation} downgraded a DONE",
            )

    def test_each_obligation_keeps_its_own_exit_code(self):
        expected = {"QUESTION": 3, "APPROVAL": 4, "OUTCOME_UNKNOWN": 5}
        for obligation, code in expected.items():
            self.assertEqual(
                self.application.classify_exit(self.Result("BLOCKED"), self.token(obligation), fail_closed=True),
                code,
            )

    def test_an_interactive_run_owes_no_machine_code(self):
        self.assertEqual(
            self.application.classify_exit(self.Result("BLOCKED"), self.token("QUESTION"), fail_closed=False), 2
        )

    def test_an_unknown_obligation_raises_instead_of_becoming_zero(self):
        # A silent default here would let a new obligation type exit 0.
        with self.assertRaises(KeyError):
            self.application.classify_exit(self.Result("BLOCKED"), self.token("SOMETHING_NEW"), fail_closed=True)


class FinishRunSurfaceTests(unittest.TestCase):
    def setUp(self):
        from veritas import application

        self.application = application
        self.calls: list[str] = []

    def report(self):
        self.calls.append("human")

    def test_machine_mode_writes_the_stream_and_skips_the_human_surface(self):
        result = type("R", (), {"terminal_status": "DONE", "task_id": "t", "run_id": "r"})()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = self.application.finish_run(
                result, [], jsonl_mode=True, fail_closed=True, human_report=self.report
            )
        self.assertEqual(code, 0)
        self.assertEqual(self.calls, [], "the human surface leaked into the machine one")
        self.assertEqual(out.getvalue(), "", "an empty jsonl mode must not fabricate lines")

    def test_streamed_live_suppresses_a_second_copy_of_the_same_stream(self):
        """The two legitimate streaming models, pinned.

        ``veritas run`` mirrors each line as it becomes durable; ``veritas-daily``
        reads the rows back and writes them once here. A caller that gets the flag
        wrong emits the stream twice -- which is what the first revision of this
        extraction did, and what the L1 durable-order assertion caught.
        """
        envelope = {
            "sequence": 1, "event_id": "e1", "kind": "RUN_TERMINAL", "schema_version": "1",
            "correlation_id": "c", "occurred_at": "2026-09-19T00:00:00Z", "run_id": "r",
            "task_id": "t", "payload": {"status": "DONE"},
        }
        result = type("R", (), {"terminal_status": "DONE", "task_id": "t", "run_id": "r"})()

        def lines(**kwargs) -> list[str]:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.application.finish_run(
                    result, [envelope], jsonl_mode=True, fail_closed=True,
                    human_report=self.report, **kwargs
                )
            return [line for line in out.getvalue().splitlines() if line.strip()]

        self.assertEqual(len(lines(streamed_live=False)), 1, "the read-back model must emit exactly once")
        self.assertEqual(lines(streamed_live=True), [], "the live model must not re-emit what it already wrote")

    def test_human_mode_reports_and_writes_no_stream(self):
        result = type("R", (), {"terminal_status": "BLOCKED", "task_id": "t", "run_id": "r"})()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = self.application.finish_run(
                result, [], jsonl_mode=False, fail_closed=False, human_report=self.report
            )
        self.assertEqual(code, 2)
        self.assertEqual(self.calls, ["human"])
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn("VERITAS_RECOVERY_TOKEN:", err.getvalue())

    def test_an_open_question_emits_one_greppable_token_line(self):
        result = type("R", (), {"terminal_status": "WAITING_FOR_INPUT", "task_id": "t9", "run_id": "r9"})()
        events = [
            {
                "sequence": 1, "event_id": "e1", "kind": "QUESTION_RAISED", "schema_version": "1",
                "correlation_id": "c", "occurred_at": "2026-09-19T00:00:00Z", "run_id": "r9",
                "task_id": "t9", "payload": {"question_id": "q1", "session_id": "s1"},
            }
        ]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = self.application.finish_run(
                result, events, jsonl_mode=True, fail_closed=True, human_report=self.report
            )
        self.assertEqual(code, 3)
        token_lines = [line for line in err.getvalue().splitlines() if line.startswith("VERITAS_RECOVERY_TOKEN:")]
        self.assertEqual(len(token_lines), 1, err.getvalue())
        self.assertIn('"obligation": "QUESTION"', token_lines[0])


class NoSecondEventStreamTests(unittest.TestCase):
    def test_the_forwarder_writes_the_store_before_mirroring(self):
        """The mirror may only ever report what is already durable."""
        from veritas.application import TypedEventForwarder

        order: list[str] = []

        class Store:
            def append_event(self, envelope):
                order.append("store")
                return 1

        forwarder = TypedEventForwarder(Store(), sink=lambda record: order.append("sink"))
        envelope = type("E", (), {"model_dump": lambda self, mode=None: {"kind": "TERMINAL", "sequence": 1}})()
        forwarder.append_event(envelope)
        self.assertEqual(order, ["store", "sink"])

    def test_a_broken_sink_never_kills_the_run(self):
        from veritas.application import TypedEventForwarder

        class Store:
            def append_event(self, envelope):
                return 1

        def explode(record):
            raise OSError("stdout closed")

        forwarder = TypedEventForwarder(Store(), sink=explode)
        envelope = type("E", (), {"model_dump": lambda self, mode=None: {"kind": "TERMINAL"}})()
        forwarder.append_event(envelope)  # must not raise
        self.assertEqual(len(forwarder.envelopes), 1, "the durable record must still be kept")
        forwarder.append_event(envelope)  # sink dropped after the first failure
        self.assertEqual(len(forwarder.envelopes), 2)


if __name__ == "__main__":
    unittest.main()

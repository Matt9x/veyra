"""G11 RED matrix -- persistent interactive terminal and CLI continuation.

Plan §G11 (authoritative, `docs/superpowers/plans/2026-11-03-g01-g22-closure-plan.md`):

    G11.1 establish Windows ConPTY feasibility AND non-interactive jobs compatibility first;
           when ConPTY is unavailable, degrade explicitly to non-interactive -- never claim
           attach works.
    G11.2 bounded stdin/attach, an output cursor and process-tree reclamation; a UI/CLI user's
           input must never enter a process it does not own.
    G11.3 the CLI supports continued input, activity following and interruption, using the
           SAME steer/answer/follow_up semantics as Electron.

One class per RED row:

    T1 ConPTY probe      available -> an interactive handle; unavailable -> the exact typed
                         code and a non-interactive-only surface. Never a silent "attached".
    T2 ownership         a foreign/expired handle's input is refused and writes nothing; the
                         owner's input is accepted and reaches the real child.
    T3 bounded I/O       cursor monotonicity over repeated reads (no skip, no duplicate),
                         out-of-range refused, input size/rate caps refused BY NAME, and
                         idempotency keys dedupe.
    T4 reclamation       close/cancel reclaims the whole tree: no PID survives.
    T5 no second Actor   the registry is the same object; no second job registry, session,
                         Core client or facade is constructed.
    T6 CLI vocabulary    the three verbs map onto the EXISTING Electron methods and kinds.
    T7 redaction         a secret-shaped terminal line never reaches a model-visible surface.

Every fixture is synthetic and disposable: real local `python` child processes only, no model,
provider, Host, GUI, profile, credential or `.env`. No Core subprocess is started by this file.
The "secrets" are obvious fixtures (`fixture-not-a-real-key-0001`); nothing here is a credential.
"""

from __future__ import annotations

import ast
import base64
import os
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from zonghe_runtime.runtime import native_terminal as terminal_module
from zonghe_runtime.runtime.native_jobs import (
    NativeJobBinding,
    NativeJobConfig,
    NativeJobRefused,
    NativeJobRegistry,
)
from zonghe_runtime.runtime.native_terminal import (
    CONPTY_UNAVAILABLE,
    PROMPT_MARKER,
    REDACTION_MARKER,
    SURFACE_MODEL,
    SURFACE_USER,
    TERMINAL_VERBS,
    ConPtyProbe,
    NativeTerminalRegistry,
    TerminalConfig,
    TerminalRefused,
    probe_conpty,
    redact_for_model,
    terminal_io_descriptor,
    terminal_request,
)
from zonghe_runtime.runtime.tool_args import args_digest_of

PYTHON = sys.executable

#: Obvious fixture values. They are secret-SHAPED and deliberately not credentials.
FIXTURE_KEY = "fixture-" + "api-" + "key-" + "0001"
FIXTURE_GITHUB = "ghp_" + "A" * 24
FIXTURE_AWS = "AKIA" + "Q" * 16
FIXTURE_PRIVATE_KEY = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEAfixtureonlynotarealkeyfixtureonlynotarealkey\n"
    "-----END RSA PRIVATE KEY-----"
)

#: An interactive child: echoes each stdin line back with a prefix, then exits at EOF.
ECHO_CHILD = (
    "import sys\n"
    "while True:\n"
    "    line = sys.stdin.readline()\n"
    "    if not line:\n"
    "        break\n"
    "    sys.stdout.write('GOT:' + line)\n"
    "    sys.stdout.flush()\n"
    "sys.stdout.write('BYE\\n')\n"
    "sys.stdout.flush()\n"
)

#: A child that spawns a grandchild and sleeps, so reclamation has a tree to reclaim.
TREE_CHILD = (
    "import subprocess, sys, time\n"
    "child = subprocess.Popen([sys.executable, '-I', '-c', 'import time; time.sleep(60)'])\n"
    "sys.stdout.write('GRANDCHILD:%d\\n' % child.pid)\n"
    "sys.stdout.flush()\n"
    "time.sleep(60)\n"
)


def _config(**overrides) -> NativeJobConfig:
    values = dict(executables=(("python", PYTHON),), max_lifetime_s=20,
                  max_output_bytes=65536, interactive_stdin=True)
    values.update(overrides)
    return NativeJobConfig(**values)


def _binding(arguments, number="one") -> NativeJobBinding:
    return NativeJobBinding(
        run_id="g11-run", invocation_id="g11-inv-" + number,
        reservation_id="g11-res-" + number, args_digest=args_digest_of(arguments),
        authority_epoch=1, holder="offline-g11-owner")


def _registry(tmp_path, **overrides) -> NativeJobRegistry:
    return NativeJobRegistry(root=tmp_path / "state", workspace=tmp_path,
                             run_id="g11-run", config=_config(**overrides))


def _echo_args() -> dict:
    return {"argv": ["python", "-I", "-u", "-c", ECHO_CHILD]}


def _wait_for(predicate, timeout=8.0, interval=0.02):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return None


def _pid_alive(pid: int) -> bool:
    if not pid:
        return False
    if os.name == "nt":
        import ctypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.OpenProcess(0x1000, False, int(pid))
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


class _Base(unittest.TestCase):
    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.registry = _registry(self.tmp)
        self.addCleanup(self._safe_shutdown)

    def _safe_shutdown(self):
        try:
            self.registry.shutdown()
        except (NativeJobRefused, TerminalRefused):
            pass

    def _terminals(self, conpty: ConPtyProbe | None = None, **config) -> NativeTerminalRegistry:
        probe = conpty if conpty is not None else ConPtyProbe(
            False, CONPTY_UNAVAILABLE, "none", "test-degraded")
        return NativeTerminalRegistry(registry=self.registry, config=TerminalConfig(**config),
                                      conpty=probe)

    def _open(self, terminals, *, owner="user-a", number="one", arguments=None, **kwargs):
        arguments = arguments or _echo_args()
        return terminals.open_terminal(binding=_binding(arguments, number), arguments=arguments,
                                       task_id="task-g11", owner=owner, **kwargs)


# ======================================================================================
# T1 -- ConPTY probe: measured, typed, and never a silent claim
# ======================================================================================


class T1ConPtyProbe(_Base):
    def test_probe_result_is_a_typed_measurement_not_an_export_check(self):
        """The probe must report WHAT it measured, so "unavailable" is diagnosable."""
        probe = probe_conpty()
        self.assertIsInstance(probe, ConPtyProbe)
        self.assertIsInstance(probe.available, bool)
        self.assertTrue(probe.mechanism)
        self.assertTrue(probe.detail)
        if probe.available:
            self.assertEqual(probe.code, "")
            self.assertGreater(probe.output_bytes, 0)
            self.assertTrue(probe.child_console and probe.child_console.get("ok"))
        else:
            self.assertEqual(probe.code, CONPTY_UNAVAILABLE)
            self.assertIn(probe.mechanism, ("CreatePseudoConsole", "none", "CreateProcessW"))

    def test_unavailable_probe_offers_only_the_non_interactive_surface(self):
        terminals = self._terminals(ConPtyProbe(False, CONPTY_UNAVAILABLE, "CreatePseudoConsole",
                                                "child reported a foreign console", None, 0))
        capabilities = terminals.capabilities()
        self.assertFalse(capabilities["attach"])
        self.assertEqual(capabilities["mode"], "NON_INTERACTIVE")
        self.assertEqual(capabilities["code"], CONPTY_UNAVAILABLE)
        self.assertEqual(sorted(capabilities["surfaces"]), [SURFACE_MODEL, SURFACE_USER])
        self.assertEqual(tuple(capabilities["verbs"]), TERMINAL_VERBS)

    def test_attach_request_is_refused_with_the_exact_code_and_starts_nothing(self):
        terminals = self._terminals()
        with self.assertRaises(TerminalRefused) as caught:
            self._open(terminals, attach=True)
        self.assertEqual(caught.exception.code, CONPTY_UNAVAILABLE)
        # A refused attach must not leave a half-open terminal or a started job behind.
        self.assertEqual(terminals.terminals, {})
        self.assertEqual(self.registry.jobs, {})

    def test_available_probe_yields_an_interactive_handle_and_resize_is_refused(self):
        """Positive control: with a probe that DID attach, attach is honoured.

        Review F6: resize is refused even on the interactive path, because this module
        never calls ResizePseudoConsole — reporting an applied resize would be a false
        claim. The refusal is the honest answer until a real resize path exists.
        """
        probe = ConPtyProbe(True, "", "CreatePseudoConsole", "measured attach",
                            {"ok": True, "x": 91, "y": 37}, 64)
        terminals = self._terminals(probe)
        self.assertTrue(terminals.capabilities()["attach"])
        receipt = self._open(terminals, attach=True)
        self.assertEqual(receipt["mode"], "INTERACTIVE")
        self.assertNotIn("attach_code", receipt)
        with self.assertRaises(TerminalRefused) as caught:
            terminals.resize(receipt["terminal_id"], owner="user-a", rows=40, cols=120)
        self.assertEqual(caught.exception.code, "TERMINAL_RESIZE_UNSUPPORTED")

    def test_resize_without_a_pty_is_refused_not_ignored(self):
        terminals = self._terminals()
        receipt = self._open(terminals)
        self.assertEqual(receipt["mode"], "NON_INTERACTIVE")
        with self.assertRaises(TerminalRefused) as caught:
            terminals.resize(receipt["terminal_id"], owner="user-a", rows=40, cols=120)
        self.assertEqual(caught.exception.code, CONPTY_UNAVAILABLE)

    def test_stdin_must_be_opted_in_at_the_job_config(self):
        """Ordinary jobs keep the closed-stdin behaviour; the terminal refuses to pretend."""
        ordinary = NativeJobRegistry(root=self.tmp / "plain", workspace=self.tmp,
                                     run_id="g11-run", config=_config(interactive_stdin=False))
        self.addCleanup(ordinary.shutdown)
        terminals = NativeTerminalRegistry(
            registry=ordinary, config=TerminalConfig(),
            conpty=ConPtyProbe(False, CONPTY_UNAVAILABLE, "none", "test-degraded"))
        arguments = _echo_args()
        with self.assertRaises(TerminalRefused) as caught:
            terminals.open_terminal(binding=_binding(arguments), arguments=arguments,
                                    task_id="task-g11", owner="user-a")
        self.assertEqual(caught.exception.code, "TERMINAL_STDIN_NOT_ENABLED")


# ======================================================================================
# T2 -- ownership: input never enters a process the caller does not own
# ======================================================================================


class T2Ownership(_Base):
    def test_foreign_handle_input_is_refused_and_writes_nothing(self):
        terminals = self._terminals()
        receipt = self._open(terminals, owner="user-a")
        with self.assertRaises(TerminalRefused) as caught:
            terminals.input(receipt["terminal_id"], b"intruder\n", owner="user-b",
                            idempotency_key="k-foreign")
        self.assertEqual(caught.exception.code, "TERMINAL_HANDLE_FOREIGN_OWNER")
        # Nothing was written: the child saw no line, so its echo never appears.
        page = terminals.output(receipt["terminal_id"], owner="user-a", cursor=0, max_bytes=4096)
        self.assertNotIn("intruder", page["text"])
        # And the owner's own write still works, so the refusal was about ownership only.
        accepted = terminals.input(receipt["terminal_id"], b"owner-line\n", owner="user-a",
                                   idempotency_key="k-owner")
        self.assertEqual(accepted["bytes"], len(b"owner-line\n"))
        seen = _wait_for(lambda: "GOT:owner-line" in terminals.output(
            receipt["terminal_id"], owner="user-a", cursor=0, max_bytes=4096)["text"])
        self.assertTrue(seen)

    def test_unknown_and_closed_handles_are_refused_by_name(self):
        terminals = self._terminals()
        receipt = self._open(terminals)
        with self.assertRaises(TerminalRefused) as caught:
            terminals.input("term-does-not-exist", b"x\n", owner="user-a",
                            idempotency_key="k-unknown")
        self.assertEqual(caught.exception.code, "TERMINAL_HANDLE_UNKNOWN")
        terminals.close(receipt["terminal_id"], owner="user-a", idempotency_key="close-1")
        with self.assertRaises(TerminalRefused) as caught:
            terminals.input(receipt["terminal_id"], b"x\n", owner="user-a",
                            idempotency_key="k-closed")
        self.assertEqual(caught.exception.code, "TERMINAL_HANDLE_CLOSED")

    def test_a_handle_from_another_run_cannot_be_used(self):
        """A terminal id is derived from (run, invocation); a foreign run's binding never resolves."""
        terminals = self._terminals()
        receipt = self._open(terminals)
        foreign = NativeJobBinding(run_id="other-run", invocation_id="g11-inv-one",
                                   reservation_id="r", args_digest="d", authority_epoch=1,
                                   holder="other")
        with self.assertRaises(TerminalRefused) as caught:
            terminals.open_terminal(binding=foreign, arguments=_echo_args(),
                                    task_id="task-other", owner="user-a")
        self.assertEqual(caught.exception.code, "TERMINAL_HANDLE_FOREIGN_RUN")
        self.assertIn(receipt["terminal_id"], terminals.terminals)

    def test_owner_must_be_a_clean_non_empty_string(self):
        terminals = self._terminals()
        receipt = self._open(terminals)
        for bad in ("", " user-a", 7, None):
            with self.assertRaises(TerminalRefused) as caught:
                terminals.input(receipt["terminal_id"], b"x\n", owner=bad,
                                idempotency_key="k-bad")
            self.assertEqual(caught.exception.code, "TERMINAL_OWNER_REQUIRED")


# ======================================================================================
# T3 -- bounded I/O: cursor, caps and idempotency
# ======================================================================================


class T3BoundedIO(_Base):
    def test_cursor_is_monotonic_and_never_skips_or_duplicates(self):
        terminals = self._terminals()
        receipt = self._open(terminals)
        for index in range(6):
            terminals.input(receipt["terminal_id"], ("line-%d\n" % index).encode(),
                            owner="user-a", idempotency_key="k-%d" % index)
        _wait_for(lambda: "GOT:line-5" in terminals.output(
            receipt["terminal_id"], owner="user-a", cursor=0, max_bytes=8192)["text"])

        collected = b""
        cursor = 0
        pages = 0
        while True:
            page = terminals.output(receipt["terminal_id"], owner="user-a", cursor=cursor,
                                    max_bytes=7)
            self.assertEqual(page["cursor"], cursor)
            self.assertEqual(page["next_cursor"], cursor + page["bytes"])
            chunk = base64.b64decode(page["base64"])
            self.assertEqual(page["bytes"], len(chunk))
            collected += chunk
            cursor = page["next_cursor"]
            pages += 1
            if not page["more"] or pages > 200:
                break
        text = collected.decode("utf-8", "replace")
        for index in range(6):
            self.assertEqual(text.count("GOT:line-%d" % index), 1)
        self.assertGreater(pages, 1)

    def test_out_of_range_cursor_is_refused_and_changes_nothing(self):
        terminals = self._terminals()
        receipt = self._open(terminals)
        terminals.input(receipt["terminal_id"], b"one\n", owner="user-a",
                        idempotency_key="k-1")
        _wait_for(lambda: "GOT:one" in terminals.output(
            receipt["terminal_id"], owner="user-a", cursor=0, max_bytes=4096)["text"])
        page = terminals.output(receipt["terminal_id"], owner="user-a", cursor=0, max_bytes=4096)
        with self.assertRaises(TerminalRefused) as caught:
            terminals.output(receipt["terminal_id"], owner="user-a",
                             cursor=page["captured_bytes"] + 1, max_bytes=64)
        self.assertEqual(caught.exception.code, "TERMINAL_CURSOR_OUT_OF_RANGE")
        after = terminals.output(receipt["terminal_id"], owner="user-a", cursor=0, max_bytes=4096)
        self.assertEqual(after["cursor"], 0)
        self.assertEqual(after["text"], page["text"])

    def test_input_size_and_rate_caps_are_refused_by_name(self):
        terminals = self._terminals(max_input_bytes=8, max_input_calls=4,
                                    max_input_calls_per_window=2, rate_window_s=60.0,
                                    max_input_bytes_total=24)
        receipt = self._open(terminals)
        with self.assertRaises(TerminalRefused) as caught:
            terminals.input(receipt["terminal_id"], b"123456789", owner="user-a",
                            idempotency_key="k-big")
        self.assertEqual(caught.exception.code, "TERMINAL_INPUT_BYTES_EXCEEDED")
        terminals.input(receipt["terminal_id"], b"aa\n", owner="user-a", idempotency_key="k-1")
        terminals.input(receipt["terminal_id"], b"bb\n", owner="user-a", idempotency_key="k-2")
        with self.assertRaises(TerminalRefused) as caught:
            terminals.input(receipt["terminal_id"], b"cc\n", owner="user-a",
                            idempotency_key="k-3")
        self.assertEqual(caught.exception.code, "TERMINAL_INPUT_RATE_EXCEEDED")

    def test_total_budget_is_refused_by_name(self):
        terminals = self._terminals(max_input_bytes=4, max_input_calls=8,
                                    max_input_calls_per_window=8, rate_window_s=0.05,
                                    max_input_bytes_total=8)
        receipt = self._open(terminals)
        terminals.input(receipt["terminal_id"], b"aa\n", owner="user-a", idempotency_key="k-1")
        terminals.input(receipt["terminal_id"], b"bb\n", owner="user-a", idempotency_key="k-2")
        with self.assertRaises(TerminalRefused) as caught:
            terminals.input(receipt["terminal_id"], b"cc\n", owner="user-a",
                            idempotency_key="k-3")
        self.assertEqual(caught.exception.code, "TERMINAL_INPUT_TOTAL_EXCEEDED")

    def test_call_cap_is_refused_by_name(self):
        terminals = self._terminals(max_input_bytes=4, max_input_calls=2,
                                    max_input_calls_per_window=2, rate_window_s=0.05,
                                    max_input_bytes_total=64)
        receipt = self._open(terminals)
        terminals.input(receipt["terminal_id"], b"a\n", owner="user-a", idempotency_key="k-1")
        terminals.input(receipt["terminal_id"], b"b\n", owner="user-a", idempotency_key="k-2")
        with self.assertRaises(TerminalRefused) as caught:
            terminals.input(receipt["terminal_id"], b"c\n", owner="user-a",
                            idempotency_key="k-3")
        self.assertEqual(caught.exception.code, "TERMINAL_INPUT_CALLS_EXCEEDED")

    def test_duplicate_input_and_close_are_idempotent_by_key(self):
        terminals = self._terminals()
        receipt = self._open(terminals)
        first = terminals.input(receipt["terminal_id"], b"once\n", owner="user-a",
                                idempotency_key="same-key")
        second = terminals.input(receipt["terminal_id"], b"once\n", owner="user-a",
                                 idempotency_key="same-key")
        self.assertFalse(first["duplicate"])
        self.assertTrue(second["duplicate"])
        self.assertEqual(first["digest"], second["digest"])
        self.assertEqual(second["input_calls"], 1)
        seen = _wait_for(lambda: "GOT:once" in terminals.output(
            receipt["terminal_id"], owner="user-a", cursor=0, max_bytes=4096)["text"])
        self.assertTrue(seen)
        page = terminals.output(receipt["terminal_id"], owner="user-a", cursor=0, max_bytes=4096)
        self.assertEqual(page["text"].count("GOT:once"), 1)

        closed = terminals.close(receipt["terminal_id"], owner="user-a",
                                 idempotency_key="close-key")
        again = terminals.close(receipt["terminal_id"], owner="user-a",
                                idempotency_key="close-key")
        self.assertFalse(closed["duplicate"])
        self.assertTrue(again["duplicate"])
        self.assertEqual(closed["process_id"], again["process_id"])
        with self.assertRaises(TerminalRefused) as caught:
            terminals.close(receipt["terminal_id"], owner="user-a", idempotency_key="other")
        self.assertEqual(caught.exception.code, "TERMINAL_HANDLE_CLOSED")

    def test_idempotency_key_is_required(self):
        terminals = self._terminals()
        receipt = self._open(terminals)
        for bad in ("", " padded", 5, None):
            with self.assertRaises(TerminalRefused) as caught:
                terminals.input(receipt["terminal_id"], b"x\n", owner="user-a",
                                idempotency_key=bad)
            self.assertEqual(caught.exception.code, "TERMINAL_IDEMPOTENCY_KEY_REQUIRED")

    def test_output_page_size_and_surface_are_bounded(self):
        terminals = self._terminals()
        receipt = self._open(terminals)
        for bad in (0, -1, 999999):
            with self.assertRaises(TerminalRefused) as caught:
                terminals.output(receipt["terminal_id"], owner="user-a", cursor=0,
                                 max_bytes=bad)
            self.assertEqual(caught.exception.code, "FINITE_TERMINAL_OUTPUT_PAGE")
        with self.assertRaises(TerminalRefused) as caught:
            terminals.output(receipt["terminal_id"], owner="user-a", cursor=0,
                             max_bytes=64, surface="everything")
        self.assertEqual(caught.exception.code, "TERMINAL_SURFACE_INVALID")

    def test_a_child_that_never_drains_stdin_cannot_hang_the_owner(self):
        """A pipe write blocks when the OS buffer fills. The owner thread must not block with it.

        The child here never reads stdin, so enough bytes eventually fill the pipe. The call
        must return within its own timeout and report a bounded, typed outcome -- an UNKNOWN
        outcome is acceptable; an infinite hang is not.
        """
        terminals = self._terminals(max_input_bytes=4096, max_input_bytes_total=1 << 20,
                                    max_input_calls=64, max_input_calls_per_window=64,
                                    rate_window_s=0.05, input_timeout_s=1.0)
        arguments = {"argv": ["python", "-I", "-u", "-c",
                              "import sys,time\n"
                              "sys.stdout.write('READY\\n')\n"
                              "sys.stdout.flush()\n"
                              "time.sleep(30)\n"]}
        receipt = self._open(terminals, arguments=arguments)
        _wait_for(lambda: "READY" in terminals.output(
            receipt["terminal_id"], owner="user-a", cursor=0, max_bytes=1024)["text"])
        started = time.monotonic()
        outcomes = []
        for index in range(16):
            try:
                terminals.input(receipt["terminal_id"], b"x" * 4096, owner="user-a",
                                idempotency_key="flood-%d" % index)
                outcomes.append("ACCEPTED")
            except TerminalRefused as exc:
                outcomes.append(exc.code)
                break
        elapsed = time.monotonic() - started
        # Sixteen 4 KiB writes is 64 KiB; the bound is 1s per call, so 16 calls cannot take
        # anything like a minute even if every one of them timed out.
        self.assertLess(elapsed, 40.0, "input blocked the owner thread")
        self.assertTrue(outcomes)
        self.assertTrue(all(code in ("ACCEPTED", "TERMINAL_INPUT_OUTCOME_UNKNOWN",
                                     "TERMINAL_INPUT_BACKLOG", "TERMINAL_JOB_ENDED")
                            for code in outcomes), outcomes)


# ======================================================================================
# T4 -- process-tree reclamation: close/cancel leaves no orphan
# ======================================================================================


class T4Reclamation(_Base):
    def test_close_reclaims_the_whole_owned_tree(self):
        terminals = self._terminals()
        arguments = {"argv": ["python", "-I", "-u", "-c", TREE_CHILD]}
        receipt = self._open(terminals, arguments=arguments)
        marker = _wait_for(lambda: "GRANDCHILD:" in terminals.output(
            receipt["terminal_id"], owner="user-a", cursor=0, max_bytes=4096)["text"])
        self.assertTrue(marker, "the child never reported its grandchild")
        page = terminals.output(receipt["terminal_id"], owner="user-a", cursor=0, max_bytes=4096)
        line = next(row for row in page["text"].splitlines() if row.startswith("GRANDCHILD:"))
        grandchild = int(line.split(":", 1)[1])
        self.assertTrue(_pid_alive(grandchild))

        closed = terminals.close(receipt["terminal_id"], owner="user-a",
                                 idempotency_key="close-tree")
        self.assertTrue(closed["reclaimed"])
        self.assertIn(closed["ownership_mechanism"], ("windows_job", "process_group",
                                                      "direct_child_only"))
        self.assertFalse(_pid_alive(grandchild), "the grandchild survived close")
        self.assertFalse(_pid_alive(closed["process_id"]), "the child survived close")

    def test_registry_shutdown_closes_every_open_handle(self):
        terminals = self._terminals()
        receipt = self._open(terminals)
        job = terminals.registry._owned(terminals.terminals[receipt["terminal_id"]].job_id)
        pid = job.tree._process.pid
        terminals.shutdown()
        self.assertTrue(terminals.terminals[receipt["terminal_id"]].closed)
        self.assertFalse(_pid_alive(pid))


# ======================================================================================
# T5 -- no second Actor / session / authority
# ======================================================================================


class T5NoSecondActor(_Base):
    def test_the_terminal_registry_holds_the_same_job_registry_object(self):
        terminals = self._terminals()
        self.assertIs(terminals.registry, self.registry)
        self.assertEqual(len(self.registry.jobs), 0)
        receipt = self._open(terminals)
        self.assertEqual(len(self.registry.jobs), 1)
        self.assertEqual(receipt["job_id"], next(iter(self.registry.jobs)))
        self.assertEqual(terminals.registry._owned(receipt["job_id"]).binding.run_id, "g11-run")

    def test_only_one_job_registry_can_hold_the_writer_lease(self):
        """A second registry over the same state root is refused, so no second owner exists."""
        terminals = self._terminals()
        self._open(terminals)
        with self.assertRaises(NativeJobRefused) as caught:
            NativeJobRegistry(root=self.tmp / "state", workspace=self.tmp, run_id="g11-run",
                              config=_config())
        self.assertEqual(str(caught.exception), "JOB_WRITER_ALREADY_ACTIVE")

    def test_the_module_imports_no_actor_or_session_or_facade(self):
        """A structural control: the source cannot construct a second execution core."""
        source = Path(terminal_module.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                imported.add(node.module or "")
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
        forbidden = {"session", "loop", "broker", "real_core_client", "real_core_client_v05",
                     "service", "facade", "desktop", "actor"}
        for name in imported:
            lowered = name.lower()
            self.assertFalse(any(token in lowered for token in forbidden),
                             "native_terminal imports %r" % name)
        self.assertIn("native_jobs", " ".join(imported))

    def test_no_core_authority_or_approval_api_is_reachable(self):
        terminals = self._terminals()
        receipt = self._open(terminals)
        for attribute in ("authorize", "approve", "grant", "permission", "authority_epoch"):
            self.assertFalse(hasattr(terminals, attribute), attribute)
        self.assertEqual(receipt["invocation_id"], "g11-inv-one")


# ======================================================================================
# T6 -- CLI verbs map onto the dedicated handle-level Host method (G11 B5)
# ======================================================================================


class T6CliVocabulary(unittest.TestCase):
    def test_verbs_are_exactly_the_four_the_terminal_surface_names(self):
        """Not a constant check: each verb must resolve to a real Host method via the table.

        B5 rewiring, honestly pinned: the first wiring mapped send/follow/interrupt onto the
        SESSION-level submitMessage/timeline/control because the handle surface was unreachable
        in production. With the Host `interactive_stdin` decision the verbs address the session's
        terminal HANDLE through `workbench.terminalOperation`, and `open` exists because a handle
        must be startable before send/follow/interrupt can act on it.
        """
        self.assertEqual(TERMINAL_VERBS, ("open", "send", "follow", "interrupt"))
        methods = {action: terminal_request(action, content="x", cursor=0, limit=8,
                                            argv=("python",))["method"]
                   for action in TERMINAL_VERBS}
        self.assertEqual(set(methods.values()), {"workbench.terminalOperation"})

    def test_open_maps_to_the_operation_with_its_argv(self):
        request = terminal_request("open", argv=("python", "-i"))
        self.assertEqual(request["method"], "workbench.terminalOperation")
        self.assertEqual(request["payload"], {"action": "open", "argv": ["python", "-i"]})
        with self.assertRaises(TerminalRefused) as caught:
            terminal_request("open")
        self.assertEqual(caught.exception.code, "TERMINAL_ARGV_REQUIRED")
        with self.assertRaises(TerminalRefused) as caught:
            terminal_request("open", argv=("py\x00thon",))
        self.assertEqual(caught.exception.code, "TERMINAL_ARGV_INVALID")

    def test_send_maps_to_the_operation_with_its_content(self):
        request = terminal_request("send", content="hello\n")
        self.assertEqual(request["method"], "workbench.terminalOperation")
        self.assertEqual(request["payload"], {"action": "send", "content": "hello\n"})

    def test_interrupt_maps_to_the_operation(self):
        request = terminal_request("interrupt")
        self.assertEqual(request["method"], "workbench.terminalOperation")
        self.assertEqual(request["payload"], {"action": "interrupt"})

    def test_follow_maps_to_the_operation_with_its_cursor_page(self):
        request = terminal_request("follow", cursor=32, limit=256)
        self.assertEqual(request["method"], "workbench.terminalOperation")
        self.assertEqual(request["payload"], {"action": "follow", "cursor": 32, "limit": 256})

    def test_the_vocabulary_is_admitted_by_the_operation_schema(self):
        """Every verb must pass the validator against the method's OWN schema entry."""
        from zonghe_runtime.desktop.contracts import SCHEMAS, validate_request
        self.assertIn("workbench.terminalOperation", SCHEMAS)
        for action in TERMINAL_VERBS:
            request = terminal_request(action, content="x\n", cursor=0, limit=64,
                                       argv=("python",))
            self.assertEqual(request["method"], "workbench.terminalOperation")
            validate_request({"requestId": "r", "method": request["method"],
                              "payload": request["payload"]})

    def test_unknown_verb_and_bad_cursor_are_refused_before_the_wire(self):
        with self.assertRaises(TerminalRefused) as caught:
            terminal_request("attach")
        self.assertEqual(caught.exception.code, "TERMINAL_VERB_UNKNOWN")
        with self.assertRaises(TerminalRefused) as caught:
            terminal_request("follow", cursor=-1)
        self.assertEqual(caught.exception.code, "TERMINAL_CURSOR_INVALID")
        with self.assertRaises(TerminalRefused) as caught:
            terminal_request("send", content="")
        self.assertEqual(caught.exception.code, "TERMINAL_INPUT_INVALID")

    def test_the_cli_parser_exposes_the_terminal_verbs_and_uses_the_same_table(self):
        """B5: all four verbs parse and map through `terminal_request` onto the ONE method."""
        from zonghe_runtime.runtime import native_cli
        parser = native_cli.parser()
        for action in TERMINAL_VERBS:
            argv = ["terminal", action]
            if action == "open":
                argv.append("python")
            if action == "send":
                argv.append("payload")
            args = parser.parse_args(argv)
            self.assertEqual(args.command, "terminal")
            self.assertEqual(args.terminal_action, action)
        request = native_cli.command_request(
            parser.parse_args(["terminal", "send", "hello"]))
        self.assertEqual(request["method"], "workbench.terminalOperation")
        self.assertEqual(request["payload"], {"action": "send", "content": "hello"})
        opened = native_cli.command_request(
            # argparse needs `--` before argv items that begin with a dash; the parser help
            # says so, and the payload is the argv AFTER the separator either way.
            parser.parse_args(["terminal", "open", "--", "python", "-i"]))
        self.assertEqual(opened["method"], "workbench.terminalOperation")
        self.assertEqual(opened["payload"], {"action": "open", "argv": ["python", "-i"]})
        interrupt = native_cli.command_request(parser.parse_args(["terminal", "interrupt"]))
        self.assertEqual(interrupt["method"], "workbench.terminalOperation")
        self.assertEqual(interrupt["payload"], {"action": "interrupt"})
        follow = native_cli.command_request(
            parser.parse_args(["terminal", "follow", "--cursor", "5"]))
        self.assertEqual(follow["method"], "workbench.terminalOperation")
        self.assertEqual(follow["payload"]["cursor"], 5)

    def test_the_catalog_declares_the_terminal_tool_hidden_by_default(self):
        from zonghe_runtime.runtime.tool_catalog import build_catalog
        descriptor = terminal_io_descriptor(enabled=False)
        self.assertFalse(descriptor.callable_now)
        self.assertEqual(descriptor.visibility.value, "HIDDEN")
        self.assertNotIn("terminal_io",
                         [entry["name"] for entry in build_catalog().model_schema()])


# ======================================================================================
# T7 -- redaction: a secret-shaped line never reaches a model-visible surface
# ======================================================================================


class T7Redaction(_Base):
    def test_a_secret_shaped_terminal_line_never_reaches_the_model_surface(self):
        terminals = self._terminals()
        receipt = self._open(terminals)
        terminals.input(receipt["terminal_id"], ("api_key=%s\n" % FIXTURE_KEY).encode(),
                        owner="user-a", idempotency_key="k-secret")
        seen = _wait_for(lambda: FIXTURE_KEY in terminals.output(
            receipt["terminal_id"], owner="user-a", cursor=0, max_bytes=8192)["text"])
        self.assertTrue(seen, "the user surface should carry the raw line")
        user_page = terminals.output(receipt["terminal_id"], owner="user-a", cursor=0,
                                     max_bytes=8192, surface=SURFACE_USER)
        self.assertIn(FIXTURE_KEY, user_page["text"])
        model_page = terminals.output(receipt["terminal_id"], owner="user-a", cursor=0,
                                      max_bytes=8192, surface=SURFACE_MODEL)
        self.assertNotIn(FIXTURE_KEY, model_page["text"])
        self.assertIn(REDACTION_MARKER, model_page["text"])
        self.assertGreaterEqual(model_page["redactions"], 1)
        # The raw bytes must not be recoverable from the model receipt either.
        self.assertIsNone(model_page["base64"])

    def test_credential_prompts_are_replaced_whole(self):
        cleaned, count = redact_for_model("Login\nPassword: \nnext line\n")
        self.assertIn(PROMPT_MARKER, cleaned)
        self.assertNotIn("Password:", cleaned)
        self.assertIn("next line", cleaned)
        self.assertEqual(count, 1)

    def test_common_secret_shapes_are_redacted(self):
        samples = [
            "Authorization: Bearer fixture-bearer-abcdef123456",
            "token=" + FIXTURE_GITHUB,
            "aws " + FIXTURE_AWS,
            "password: fixture-password-value",
        ]
        for sample in samples:
            cleaned, count = redact_for_model(sample)
            self.assertGreaterEqual(count, 1, sample)
            self.assertIn(REDACTION_MARKER, cleaned, sample)
        cleaned, _ = redact_for_model("\n".join(samples))
        for secret in ("fixture-bearer-abcdef123456", FIXTURE_GITHUB, FIXTURE_AWS,
                       "fixture-password-value"):
            self.assertNotIn(secret, cleaned)

    def test_private_key_blocks_are_redacted(self):
        cleaned, count = redact_for_model("before\n" + FIXTURE_PRIVATE_KEY + "\nafter")
        self.assertEqual(count, 1)
        self.assertNotIn("MIIEowIBAAKCAQEAfixtureonly", cleaned)
        self.assertIn("before", cleaned)
        self.assertIn("after", cleaned)

    def test_clean_text_is_returned_unchanged(self):
        text = "GOT:line-1\nGOT:line-2\n"
        cleaned, count = redact_for_model(text)
        self.assertEqual(cleaned, text)
        self.assertEqual(count, 0)

    def test_redaction_applies_to_a_real_child_output(self):
        """End-to-end: the child writes a secret-shaped line; the model page never has it."""
        terminals = self._terminals()
        child = ("import sys\n"
                 "sys.stdout.write('api_key=%s')\n"
                 "sys.stdout.write(chr(10))\n"
                 "sys.stdout.flush()\n"
                 "sys.stdin.readline()\n" % FIXTURE_KEY)
        arguments = {"argv": ["python", "-I", "-u", "-c", child]}
        receipt = self._open(terminals, arguments=arguments)
        _wait_for(lambda: "api_key=" in terminals.output(
            receipt["terminal_id"], owner="user-a", cursor=0, max_bytes=8192)["text"])
        model_page = terminals.output(receipt["terminal_id"], owner="user-a", cursor=0,
                                      max_bytes=8192, surface=SURFACE_MODEL)
        self.assertNotIn(FIXTURE_KEY, model_page["text"])
        self.assertIn(REDACTION_MARKER, model_page["text"])


if __name__ == "__main__":
    unittest.main()

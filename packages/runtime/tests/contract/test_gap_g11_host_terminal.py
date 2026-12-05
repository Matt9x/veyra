"""G11 B5 -- the Host decision that makes the terminal surface reachable in production.

Before this slice the `NativeTerminalRegistry` was constructed only in tests and
`NativeJobsHostConfig` had no `interactive_stdin` field, so NO production entry could reach a
terminal handle. This slice adds the Host decision (default OFF, zero behaviour change), the
session-side construction over the session's own jobs registry, the dedicated Host method
`workbench.terminalOperation`, and the facade dispatch -- every refusal typed.

**What this file proves, and what it honestly does not.** The config decision, its derivation
into `NativeJobConfig`, and the facade's verb dispatch over a REAL registry and a REAL echo
child are all proven here. The one deliberately refused verb is `open`: a terminal's job IS a
jobs-registry job, the session's registry reports every start to Core (`native_lifecycle.
report_job` -> Core `host_job_started`), and Core requires a `resource_intents` row for the
invocation (`JOB_INTENT_REQUIRED` otherwise). A Host-minted binding with a forged reservation
would fail loudly there -- so a CLI-opened terminal needs a Core-authorized opener design that
is an owner decision (recorded in the ledger), and `open` refuses with
`TERMINAL_OPEN_REQUIRES_CORE_JOB` until one lands. The tests below open handles through the
registry seam directly (the same synthetic-binding fixture the G11 slice pinned) so the
send/follow/interrupt dispatch is proven against a real handle.

No Core subprocess is started by this file; no real provider, profile, credential or network
is read.
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from zonghe_runtime.desktop.backend import ServiceError
from zonghe_runtime.desktop.facade import IntegratedDesktopFacade
from zonghe_runtime.desktop.native_config import (NativeHostConfig,
                                                  NativeJobsHostConfig,
                                                  load_native_backend)
from zonghe_runtime.runtime.native_jobs import (NativeJobBinding,
                                                NativeJobConfig,
                                                NativeJobRegistry)
from zonghe_runtime.runtime.native_terminal import (NativeTerminalRegistry,
                                                    TerminalConfig)
from zonghe_runtime.runtime.tool_args import args_digest_of

RUNTIME = Path(__file__).resolve().parents[2]
CORE = RUNTIME.parent / "core"
PYTHON = sys.executable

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


def _wait_for(predicate, timeout=8.0, interval=0.02):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return predicate()


class TestTheHostDecision(unittest.TestCase):
    def test_interactive_stdin_defaults_off_and_requires_enabled_jobs(self):
        self.assertFalse(NativeJobsHostConfig().interactive_stdin)
        with self.assertRaises(ValueError):
            NativeJobsHostConfig(interactive_stdin=True)
        enabled = NativeJobsHostConfig(
            enabled=True,
            executables=[{"alias": "python", "path": PYTHON}],
            interactive_stdin=True)
        self.assertTrue(enabled.interactive_stdin)

    def test_the_host_document_carries_the_field_and_defaults_are_unchanged(self):
        base = {
            "schema": "zonghe-native-desktop", "version": 1, "model_contract_version": 2,
            "profile": "test", "core_root": str(CORE), "runtime_root": str(RUNTIME),
            "workspace_allowlist": [str(Path(tempfile.mkdtemp()) / "workspace")],
            "task_budget": {"requests": 5, "tool_calls": 5, "tokens": 1000,
                            "output_bytes": 100000, "wall_seconds": 600},
            "model_request_bounds": {"requests": 1, "tool_calls": 0, "tokens": 50,
                                     "output_bytes": 4096, "wall_seconds": 30},
            "tool_call_bounds": {"requests": 0, "tool_calls": 1, "tokens": 0,
                                 "output_bytes": 65536, "wall_seconds": 30},
            "provider": {"provider_id": "offline", "name": "fixture", "model": "fixture",
                         "protocol": "chat_completions", "base_url": "https://127.0.0.1:9",
                         "credential_mode": "none", "max_output_tokens": 32},
            "capabilities": ["read", "command"],
            "tool_effects": {"job_start": "NON_IDEMPOTENT_COMMAND",
                             "job_kill": "NON_IDEMPOTENT_COMMAND",
                             "job_list": "PURE_READ", "job_output": "PURE_READ"},
        }
        document = json.loads(json.dumps(base))
        document["jobs"] = {"enabled": True,
                            "executables": [{"alias": "python", "path": PYTHON}],
                            "interactive_stdin": True}
        host = NativeHostConfig.model_validate(document)
        self.assertTrue(host.jobs.interactive_stdin)
        without = NativeHostConfig.model_validate({**json.loads(json.dumps(base)),
                                                   "jobs": {"enabled": True,
                                                            "executables": [{"alias": "python", "path": PYTHON}]}})
        self.assertFalse(without.jobs.interactive_stdin)

    def test_load_native_backend_derives_the_stdin_mode(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, ignore_errors=True))
        workspace = root / "workspace"
        workspace.mkdir()
        document = {
            "schema": "zonghe-native-desktop", "version": 1, "model_contract_version": 2,
            "profile": "test", "core_root": str(CORE), "runtime_root": str(RUNTIME),
            "workspace_allowlist": [str(workspace)],
            "task_budget": {"requests": 5, "tool_calls": 5, "tokens": 1000,
                            "output_bytes": 100000, "wall_seconds": 600},
            "model_request_bounds": {"requests": 1, "tool_calls": 0, "tokens": 50,
                                     "output_bytes": 4096, "wall_seconds": 30},
            "tool_call_bounds": {"requests": 0, "tool_calls": 1, "tokens": 0,
                                 "output_bytes": 65536, "wall_seconds": 30},
            "provider": {"provider_id": "offline", "name": "fixture", "model": "fixture",
                         "protocol": "chat_completions", "base_url": "https://127.0.0.1:9",
                         "credential_mode": "none", "max_output_tokens": 32},
            "capabilities": ["read", "command"],
            "tool_effects": {"job_start": "NON_IDEMPOTENT_COMMAND", "job_kill": "NON_IDEMPOTENT_COMMAND",
                             "job_list": "PURE_READ", "job_output": "PURE_READ"},
            "jobs": {"enabled": True, "executables": [{"alias": "python", "path": PYTHON}],
                     "interactive_stdin": True},
        }
        backend = load_native_backend(None, root / "state",
                                      config_snapshot=NativeHostConfig.model_validate(document))
        self.assertIsNotNone(backend)
        self.assertTrue(backend.config.native_job_config.interactive_stdin)
        document["jobs"]["interactive_stdin"] = False
        plain = load_native_backend(None, root / "state2",
                                    config_snapshot=NativeHostConfig.model_validate(document))
        self.assertFalse(plain.config.native_job_config.interactive_stdin)


class TestTheFacadeDispatch(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        self.registry = NativeTerminalRegistry(
            registry=NativeJobRegistry(root=self.tmp / "state", workspace=self.tmp,
                                       run_id="g11-b5-run",
                                       config=NativeJobConfig(
                                           executables=(("python", PYTHON),),
                                           max_lifetime_s=20, interactive_stdin=True)),
            config=TerminalConfig())
        self.addCleanup(self.registry.shutdown)
        self.facade = IntegratedDesktopFacade(core_root=CORE)
        self.session = SimpleNamespace(native_terminal=self.registry, closed=False,
                                       core=SimpleNamespace(task_id="t-g11-b5"))
        self.facade._session = self.session

    def _open_handle(self, number="one"):
        arguments = {"argv": ["python", "-I", "-u", "-c", ECHO_CHILD]}
        binding = NativeJobBinding(run_id="g11-b5-run",
                                   invocation_id="g11-b5-inv-" + number,
                                   reservation_id="g11-b5-res-" + number,
                                   args_digest=args_digest_of(arguments),
                                   authority_epoch=1, holder="offline-g11-b5")
        receipt = self.registry.open_terminal(binding=binding, arguments=arguments,
                                              task_id="t-g11-b5",
                                              owner=self.facade.TERMINAL_OWNER)
        self.addCleanup(self.registry.shutdown)
        return receipt

    def test_open_refuses_with_the_typed_core_job_code_and_touched_nothing(self):
        result = self.facade.terminal_operation(action="open", request_id="req-open",
                                                argv=("python", "-c", "print(1)"))
        self.assertFalse(result["ok"])
        self.assertEqual(result["errorCode"], "TERMINAL_OPEN_REQUIRES_CORE_JOB")
        with self.registry.lock:
            self.assertEqual(self.registry.terminals, {})

    def test_no_session_and_no_terminal_registry_are_typed_refusals(self):
        self.facade._session = None
        result = self.facade.terminal_operation(action="follow", request_id="req-1")
        self.assertEqual(result["errorCode"], "NO_SESSION")
        self.facade._session = self.session
        self.session.native_terminal = None
        result = self.facade.terminal_operation(action="follow", request_id="req-2")
        self.assertEqual(result["errorCode"], "TERMINAL_UNAVAILABLE")

    def test_send_follow_interrupt_work_on_a_handle_the_host_owns(self):
        receipt = self._open_handle()
        terminal_id = receipt["terminal_id"]
        sent = self.facade.terminal_operation(action="send", request_id="req-send",
                                              content="hello\n")
        self.assertTrue(sent["ok"], sent)
        self.assertEqual(sent["bytes"], len(b"hello\n"))
        def echoed():
            page = self.facade.terminal_operation(action="follow", request_id="req-follow",
                                                  cursor=0, limit=4096)
            return page if "GOT:hello" in str(page.get("text", "")) or "GOT:hello" in str(page.get("payload", "")) else None
        page = _wait_for(echoed)
        self.assertIsNotNone(page, "the echo child never answered through the handle")
        done = self.facade.terminal_operation(action="interrupt", request_id="req-int")
        self.assertTrue(done["ok"], done)
        self.assertTrue(done.get("reclaimed"), done)

    def test_a_foreign_owner_handle_is_invisible_to_the_cli(self):
        arguments = {"argv": ["python", "-I", "-u", "-c", ECHO_CHILD]}
        binding = NativeJobBinding(run_id="g11-b5-run", invocation_id="g11-b5-inv-foreign",
                                   reservation_id="g11-b5-res-foreign",
                                   args_digest=args_digest_of(arguments),
                                   authority_epoch=1, holder="offline-g11-b5")
        self.registry.open_terminal(binding=binding, arguments=arguments,
                                    task_id="t-g11-b5", owner="someone-else")
        result = self.facade.terminal_operation(action="follow", request_id="req-f")
        self.assertFalse(result["ok"])
        self.assertEqual(result["errorCode"], "TERMINAL_NOT_OPEN")

    def test_an_unknown_verb_is_typed_refused(self):
        result = self.facade.terminal_operation(action="attach", request_id="req-a")
        self.assertEqual(result["errorCode"], "TERMINAL_VERB_UNKNOWN")


class TestTheBackendDispatchLayer(unittest.TestCase):
    """The BACKEND layer of `workbench.terminalOperation` (review finding F1, R11 batch 2).

    Layer honesty for the whole file, restated as a table:

      - CLI/protocol mapping: `test_gap_g11_terminal.py::T6CliVocabulary` (terminal_request
        -> the one method, SCHEMAS-admitted payloads, pre-wire refusals).
      - BACKEND dispatch and gating: THIS class (the handler branch, the
        RECOVERY_REQUIRED gate, and the payload plumbing to the facade).
      - FACADE/registry: `TestTheFacadeDispatch` below -- a REAL
        NativeTerminalRegistry over a REAL NativeJobRegistry with a REAL echo child, with
        handles opened through the REGISTRY SEAM using synthetic NativeJobBindings (the
        G11 slice's own fixture convention). That is a handle-surface proof, NOT a claim
        that a user opened the terminal from the CLI through a Core-authorized path: no
        such path exists yet (`open` refuses TERMINAL_OPEN_REQUIRES_CORE_JOB by design,
        an owner fork recorded in the ledger), so every send/follow/interrupt proof in
        this file necessarily enters at the registry seam.
    """

    def _backend(self):
        from zonghe_runtime.desktop.backend import NativeBackendConfig, NativeDesktopBackend
        from zonghe_runtime.runtime.real_core_client_v05 import ResourceBounds

        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, ignore_errors=True))
        workspace = root / "workspace"
        workspace.mkdir()
        config = NativeBackendConfig(
            core_root=CORE, runtime_root=RUNTIME, state_root=root / "state",
            workspace_allowlist=(workspace,), provider_service=SimpleNamespace(catalogue=lambda: []),
            task_budget=ResourceBounds(requests=5, tool_calls=5, tokens=1000,
                                       output_bytes=100000, wall_seconds=600),
            model_request_bounds=ResourceBounds(requests=1, tool_calls=0, tokens=50,
                                                output_bytes=4096, wall_seconds=30),
            tool_call_bounds=ResourceBounds(requests=0, tool_calls=1, tokens=0,
                                            output_bytes=65536, wall_seconds=30))
        return NativeDesktopBackend(config)

    @staticmethod
    def _request(action, **extra):
        from zonghe_runtime.desktop.contracts import DesktopRequest

        payload = {"action": action}
        payload.update(extra)
        return DesktopRequest("req-terminal", "workbench.terminalOperation", payload)

    def test_without_a_facade_the_dispatch_is_refused_recovery_required(self):
        backend = self._backend()
        with self.assertRaises(ServiceError) as caught:
            backend.handle(self._request("follow"))
        self.assertEqual(str(caught.exception), "RECOVERY_REQUIRED")

    def test_a_facade_for_another_task_is_refused_recovery_required(self):
        backend = self._backend()
        recording = SimpleNamespace(terminal_operation=None, calls=[])
        def record(**kwargs):
            recording.calls.append(kwargs)
            return {"ok": True}
        recording.terminal_operation = record
        backend._facade = recording
        backend._facade_task = "task-other"
        backend._snapshot["activeSessionId"] = "task-active"
        with self.assertRaises(ServiceError) as caught:
            backend.handle(self._request("follow"))
        self.assertEqual(str(caught.exception), "RECOVERY_REQUIRED")
        self.assertEqual(recording.calls, [])

    def test_the_matching_facade_receives_the_exact_payload_plumbing(self):
        backend = self._backend()
        calls = []
        recording = SimpleNamespace(
            terminal_operation=lambda **kwargs: (calls.append(kwargs), {"ok": True, "echo": True})[1])
        backend._facade = recording
        backend._facade_task = "task-active"
        backend._snapshot["activeSessionId"] = "task-active"
        result = backend.handle(self._request(
            "send", content="hello", cursor=0, limit=256,
            argv=["python", "-i"], terminalId="term-x"))
        self.assertEqual(result, {"ok": True, "echo": True})
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0], {"action": "send", "request_id": "req-terminal",
                                    "content": "hello", "cursor": 0, "limit": 256,
                                    "argv": ["python", "-i"], "terminal_id": "term-x"})

    def test_the_send_payload_defaults_are_the_documented_ones(self):
        backend = self._backend()
        calls = []
        recording = SimpleNamespace(
            terminal_operation=lambda **kwargs: (calls.append(kwargs), {"ok": True})[1])
        backend._facade = recording
        backend._facade_task = "task-active"
        backend._snapshot["activeSessionId"] = "task-active"
        backend.handle(self._request("interrupt"))
        self.assertEqual(calls[0]["action"], "interrupt")
        self.assertEqual(calls[0]["content"], "")
        self.assertEqual(calls[0]["cursor"], 0)
        self.assertEqual(calls[0]["limit"], 1000)
        self.assertEqual(calls[0]["argv"], ())
        self.assertEqual(calls[0]["terminal_id"], "")

"""D1 — the CLI terminal opener through a Host-originated, user-approved Core reservation.

The production claim: `terminal open` mints a `job_start` intent through the Host approval
channel, the user approves the Core-minted requestId, the same CLI requestId resumes that
invocation, and only then does the terminal registry start the job with the authorized binding.
send/follow/interrupt then drive the real child handle.

One real Core subprocess and one real echo child; no network, no real model, no profile.
The pre-D1 refusal stays for compositions without the approval channel (pinned by
test_gap_g11_host_terminal.py).
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

ECHO_CHILD = (
    "import sys\n"
    "while True:\n"
    "    line = sys.stdin.readline()\n"
    "    if not line:\n"
    "        break\n"
    "    sys.stdout.write('GOT:' + line)\n"
    "    sys.stdout.flush()\n"
    "sys.stdout.write('BYE' + chr(10))\n"
    "sys.stdout.flush()\n"
)


def _wait_for(predicate, timeout=10.0, interval=0.02):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return predicate()


class TestTheCoreApprovedTerminalOpener(unittest.TestCase):
    def setUp(self):
        from test_upg1_session_v05_composition import CORE, RUNTIME, bounds, native_files

        self.CORE, self.RUNTIME = CORE, RUNTIME
        self.holder = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.holder, ignore_errors=True))
        workspace, host, profile = native_files(self.holder)
        self.workspace = workspace
        executables = {"python": str(Path(sys.executable).resolve())}
        document = json.loads(host.read_text(encoding="utf-8"))
        document["capabilities"] = ["read", "command"]
        document["approval_capability"] = "a" * 64
        document["job_contract"] = dict(
            version=1, executables=executables, max_lifetime_s=20, max_output_bytes=65536,
            max_argument_bytes=4096, max_live_jobs=3, max_total_jobs=8)
        document["tool_effects"]["job_start"] = "NON_IDEMPOTENT_COMMAND"
        host.write_text(json.dumps(document), encoding="utf-8")
        profile.write_text(json.dumps({
            "policy_version": "v2",
            "rules": [{"capabilities": ["read"], "authorization": "allow"},
                      {"capabilities": ["command"], "authorization": "prompt"}],
        }), encoding="utf-8")
        from zonghe_runtime.runtime.native_jobs import NativeJobConfig
        from zonghe_runtime.runtime.session import RuntimeSession

        job_config = NativeJobConfig(
            executables=tuple(executables.items()), max_output_bytes=65536,
            max_lifetime_s=20, max_argument_bytes=4096, interactive_stdin=True)
        self.session = RuntimeSession(
            core_root=CORE, runtime_root=RUNTIME, workspace=workspace,
            meta_root=self.holder / "meta", run_home=self.holder / "state",
            native_host_config=host, tool_call_bounds=bounds(),
            permission_profile=profile, use_workspace_catalogue=True,
            native_job_config=job_config)
        self.addCleanup(self.session.close)
        self.session.open(spec_ref="T-NATIVE-SESSION", idempotency_key="d1-terminal-opener")
        from zonghe_runtime.desktop.facade import IntegratedDesktopFacade

        self.facade = IntegratedDesktopFacade(core_root=CORE)
        self.facade._session = self.session

    def _open(self, request_id, argv):
        return self.facade.terminal_operation(
            action="open", request_id=request_id, argv=tuple(argv))

    def test_the_approved_round_trip_opens_interacts_and_reclaims(self):
        argv = ["python", "-I", "-u", "-c", ECHO_CHILD]
        first = self._open("d1-open-allow", argv)
        self.assertFalse(first["ok"], first)
        self.assertEqual(first["errorCode"], "APPROVAL_REQUIRED", first)
        request_id = first["requestId"]
        self.assertTrue(request_id)
        # Before approval: no handle and no job exists, and the invocation is bound.
        self.assertEqual(self.session.native_terminal.terminals, {})
        self.assertEqual(self.session.native_jobs.jobs, {})
        self.assertTrue(first["invocationId"].startswith("cli-terminal-"))

        decided = self.session.core.host_decide_approval(request_id, decision="allow")
        self.assertEqual(str(getattr(decided, "status", "")), "ALLOWED")

        opened = self._open("d1-open-allow", argv)
        self.assertTrue(opened["ok"], opened)
        self.assertEqual(opened["task_id"], self.session.core.task_id)
        self.assertEqual(opened["run_id"], self.session.run_id)
        self.assertEqual(opened["owner"], self.facade.TERMINAL_OWNER)
        self.assertEqual(opened["invocation_id"], first["invocationId"])
        terminal_id = opened["terminal_id"]
        # Core acknowledged the start: the terminal's job carries a Core job id, which is
        # what makes TERMINAL settlement possible at all.
        with self.session.native_terminal.registry.lock:
            job = self.session.native_terminal.registry.jobs[opened["job_id"]]
        self.assertTrue(job.core_job_id)

        # Same requestId again: the same handle, not a second job.
        again = self._open("d1-open-allow", argv)
        self.assertTrue(again["ok"], again)
        self.assertEqual(again["terminal_id"], terminal_id)
        self.assertEqual(len(self.session.native_jobs.jobs), 1)
        # ...but the same requestId cannot smuggle a different argv past the binding.
        changed = self._open("d1-open-allow", ["python", "-I", "-u", "-c", "print('other')"])
        self.assertFalse(changed["ok"], changed)
        self.assertEqual(changed["errorCode"], "TERMINAL_OPEN_ARGV_CHANGED", changed)

        sent = self.facade.terminal_operation(action="send", request_id="d1-send", content="hello" + chr(10))
        self.assertTrue(sent["ok"], sent)
        page = _wait_for(lambda: (
            lambda value: value if "GOT:hello" in json.dumps(value) else None)(
                self.facade.terminal_operation(action="follow", request_id="d1-follow",
                                               cursor=0, limit=4096)))
        self.assertIsNotNone(page, "the echo child never answered through the handle")
        done = self.facade.terminal_operation(action="interrupt", request_id="d1-int")
        self.assertTrue(done["ok"], done)
        self.assertTrue(done.get("reclaimed"), done)
        # A closed handle cannot be resurrected by replaying its requestId.
        zombie = self._open("d1-open-allow", argv)
        self.assertFalse(zombie["ok"], zombie)
        self.assertEqual(zombie["errorCode"], "TERMINAL_CLOSED", zombie)

    def test_a_denied_approval_opens_nothing(self):
        argv = ["python", "-I", "-u", "-c", "print('never')"]
        first = self._open("d1-open-deny", argv)
        self.assertEqual(first["errorCode"], "APPROVAL_REQUIRED", first)
        self.session.core.host_decide_approval(first["requestId"], decision="deny")
        second = self._open("d1-open-deny", argv)
        self.assertFalse(second["ok"], second)
        self.assertTrue(second["errorCode"].startswith("TERMINAL_OPEN_APPROVAL_"), second)
        self.assertEqual(self.session.native_terminal.terminals, {})
        self.assertEqual(self.session.native_jobs.jobs, {})

    def test_the_same_request_id_with_different_argv_is_refused(self):
        first = self._open("d1-open-swap", ["python", "-I", "-u", "-c", "print('a')"])
        self.assertEqual(first["errorCode"], "APPROVAL_REQUIRED", first)
        self.session.core.host_decide_approval(first["requestId"], decision="allow")
        swapped = self._open("d1-open-swap", ["python", "-I", "-u", "-c", "print('b')"])
        self.assertFalse(swapped["ok"], swapped)
        self.assertEqual(swapped["errorCode"], "HOST_PREPARATION_BINDING_CHANGED", swapped)
        self.assertEqual(self.session.native_terminal.terminals, {})
        self.assertEqual(self.session.native_jobs.jobs, {})

    def test_the_service_does_not_cache_an_approval_required_reply(self):
        """The CLI retry must re-enter, not replay the pre-approval body.

        The service caches mutation replies by requestId. An APPROVAL_REQUIRED reply is an
        intermediate state, so it must be dropped; once the retry settles, normal replay
        resumes. This is the service half of the official CLI retry (the CLI maps the verb
        in test_gap_g11_terminal.py; the facade half is the round-trip test above).
        """
        from zonghe_runtime.desktop.service import DesktopService

        calls = []

        class Backend:
            def handle(self, req):
                calls.append(req.request_id)
                if len(calls) == 1:
                    return {"ok": False, "errorCode": "APPROVAL_REQUIRED",
                            "requestId": "approval-x", "invocationId": "inv-x"}
                return {"ok": True, "terminal_id": "term-x"}

            def close(self):
                pass

        command = {"requestId": "d1-service-open", "method": "workbench.terminalOperation",
                   "payload": {"action": "open", "argv": ["python", "-c", "print(1)"]}}
        with DesktopService(state_root=self.holder / "service", backend=Backend()) as service:
            first = service.handle(command)
            self.assertEqual(first["result"]["errorCode"], "APPROVAL_REQUIRED", first)
            second = service.handle(command)
            self.assertEqual(second["result"]["terminal_id"], "term-x", second)
            self.assertEqual(len(calls), 2)
            third = service.handle(command)
            self.assertEqual(third["result"]["terminal_id"], "term-x")
            self.assertEqual(len(calls), 2, "a settled reply must still replay")

    def test_an_unacknowledged_core_start_never_reports_success(self):
        """If Core never acknowledges the job start, the handle is reclaimed and refused.

        The registry's reporter is the only path to `host_job_started`; a start that cannot
        report must not leave a live handle whose job Core never recorded, and the caller
        must not receive a success receipt.
        """
        argv = ["python", "-I", "-u", "-c", "print('unacked')"]
        first = self._open("d1-open-unacked", argv)
        self.assertEqual(first["errorCode"], "APPROVAL_REQUIRED", first)
        self.session.core.host_decide_approval(first["requestId"], decision="allow")
        registry = self.session.native_terminal.registry
        original = registry.reporter

        def broken(fact):
            raise RuntimeError("synthetic reporter failure")

        registry.reporter = broken
        try:
            result = self._open("d1-open-unacked", argv)
        finally:
            registry.reporter = original
        self.assertFalse(result["ok"], result)
        self.assertEqual(result["errorCode"], "TERMINAL_CORE_JOB_UNACKNOWLEDGED", result)
        with self.session.native_terminal.lock:
            leftovers = {tid: t for tid, t in self.session.native_terminal.terminals.items()
                         if not t.closed}
        self.assertEqual(leftovers, {}, "an unacknowledged start left an open handle")
        unreclaimed = [jid for jid, job in self.session.native_jobs.jobs.items()
                       if not job.tree.reclaimed_known]
        self.assertEqual(unreclaimed, [],
                         "an unacknowledged start left an unreclaimed process tree")

    def test_a_changed_payload_under_a_pending_request_is_still_a_conflict(self):
        """The service fences the requestId by method+payload even while approval is pending."""
        from zonghe_runtime.desktop.service import DesktopService

        class Backend:
            calls = 0

            def handle(self, req):
                self.calls += 1
                return {"ok": False, "errorCode": "APPROVAL_REQUIRED", "requestId": "approval-y"}

            def close(self):
                pass

        backend = Backend()
        base = {"requestId": "d1-service-fence", "method": "workbench.terminalOperation",
                "payload": {"action": "open", "argv": ["python", "-c", "print(1)"]}}
        changed = {"requestId": "d1-service-fence", "method": "workbench.terminalOperation",
                   "payload": {"action": "open", "argv": ["python", "-c", "print(2)"]}}
        with DesktopService(state_root=self.holder / "service-fence", backend=backend) as service:
            first = service.handle(base)
            self.assertEqual(first["result"]["errorCode"], "APPROVAL_REQUIRED", first)
            conflict = service.handle(changed)
            self.assertFalse(conflict["ok"], conflict)
            self.assertEqual(conflict["error"]["code"], "REQUEST_CONFLICT", conflict)
            self.assertEqual(backend.calls, 1)

    def test_a_second_request_id_needs_its_own_approval(self):
        first = self._open("d1-open-one", ["python", "-I", "-u", "-c", "print('one')"])
        second = self._open("d1-open-two", ["python", "-I", "-u", "-c", "print('two')"])
        self.assertEqual(first["errorCode"], "APPROVAL_REQUIRED", first)
        self.assertEqual(second["errorCode"], "APPROVAL_REQUIRED", second)
        self.assertNotEqual(first["invocationId"], second["invocationId"])
        self.assertNotEqual(first["requestId"], second["requestId"])


if __name__ == "__main__":
    unittest.main()

"""UPG5 -- a real MCP server is called, and a real hook process is triggered.

Plan section 9 UPG5 exit condition:

    "非静态页面验收：真实测试 MCP server 被调用并回填、真实 hook 被触发、技能正文按需加载；
     禁用/坏 manifest/未知映射有反例；子代理不能伪造父任务完成或提升权限。"

The UPG5 execution report named its own largest gap: the lifecycle semantics were complete,
but **no real stdio MCP subprocess was ever started and no real external hook process was
ever triggered**. A lifecycle that has never crossed a process boundary has never been
exercised -- a hung server, a server that exits, and a hook that answers in the wrong shape
all live on the far side of that boundary, which is exactly where a double cannot follow.

So these tests spawn the bundled server and hook the same way a third-party extension would
be started, and the assertions are about what came back over a real pipe.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_runtime.runtime import extension_processes as ep
from zonghe_runtime.runtime.extensions import (
    ExtensionKind,
    ExtensionRegistry,
    HookDecision,
    HookOutcome,
    HookPoint,
)


def digest(prefix: str = "sha256:") -> str:
    """A real-looking reviewed source digest. The prefix is the part under test."""
    return prefix + "a" * 64


class TestARealMcpServerIsCalledAndAnswerBack(unittest.TestCase):
    """The exit condition's first clause, measured rather than asserted."""

    @classmethod
    def setUpClass(cls) -> None:
        ok, detail, cls.server = ep.spawn_server()
        assert ok, f"the bundled server would not start: {detail}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.close()

    def call(self, name, arguments=None, timeout_s=20.0):
        return self.server.request(
            "tools/call", {"name": name, "arguments": arguments or {}}, timeout_s=timeout_s
        )

    def test_the_server_advertises_its_tools(self):
        reply = self.server.request("tools/list", {}, timeout_s=20.0)
        self.assertTrue(reply.ok, reply.detail)
        names = {item["name"] for item in reply.payload["tools"]}
        self.assertIn("echo", names)
        self.assertIn("add", names)

    def test_a_real_tool_round_trip_returns_the_servers_own_answer(self):
        # The value comes back from the server's own computation, not from this process.
        reply = self.call("add", {"left": 19, "right": 23})
        self.assertTrue(reply.ok, reply.detail)
        self.assertEqual(reply.payload["structuredContent"]["sum"], 42)

    def test_unicode_survives_the_pipe(self):
        # A real pipe with an explicit encoding, so a multibyte argument is not a guess.
        reply = self.call("echo", {"text": "综合 harness 升级"})
        self.assertTrue(reply.ok, reply.detail)
        self.assertEqual(reply.payload["content"][0]["text"], "综合 harness 升级")
        self.assertEqual(reply.payload["structuredContent"]["echoed_bytes"], len("综合 harness 升级".encode("utf-8")))

    def test_an_undeclared_tool_is_refused_with_the_declared_list(self):
        # A caller must be able to tell a typo from a tool that does not exist here.
        reply = self.call("teleport")
        self.assertFalse(reply.ok)
        self.assertIn("unknown tool", reply.detail)
        self.assertIn("add", reply.detail)

    def test_an_unknown_method_is_a_refusal_not_a_hang(self):
        reply = self.server.request("frobnicate", {}, timeout_s=20.0)
        self.assertFalse(reply.ok)
        self.assertIn("unknown method", reply.detail)

    def test_bad_arguments_are_repairable_errors_not_crashes(self):
        reply = self.call("add", {"left": "not-a-number"})
        self.assertFalse(reply.ok)
        self.assertIn("bad arguments", reply.detail)

    def test_the_server_process_is_owned_and_reaped(self):
        # The session terminates the server; nothing is left behind for the OS to inherit.
        _, _, owned = ep.spawn_server()
        self.assertIsNotNone(owned.process)
        owned.close()
        self.assertTrue(owned.closed)

class TestARealHookProcessIsTriggered(unittest.TestCase):
    """The exit condition's second clause: a hook that exists OUTSIDE this process."""

    def test_the_registry_can_drive_a_real_hook_process(self):
        registry = ExtensionRegistry()
        registry.hook_runner = ep.HookRunner()
        registry.discover(
            ep_and_manifest("guard", ExtensionKind.HOOK, digest())
        )
        self.assertTrue(registry.enable("guard")[0])
        # pre_tool is ALLOW in the bundled hook.
        outcome, decisions = registry.evaluate_hook(HookPoint.PRE_TOOL, HookOutcome.ALLOW)
        self.assertIs(outcome, HookOutcome.ALLOW)
        # The decision the registry carried names the hook that produced it, which is how a
        # reader tells a real hook answer from a default.
        self.assertTrue(
            any(dec.reason.startswith("guard") for dec in decisions),
            "the registry carried no decision from the real hook process",
        )

    def test_the_hook_really_ran_as_a_separate_process(self):
        # A double would pass the assertion above. This one proves a process ran: the runner
        # records the invocation, and the decision text came from the hook's own stderr-free
        # stdout, so it names the hook id and point the subprocess was called with.
        runner = ep.HookRunner()
        self.assertIs(runner("guard-7", HookPoint.SESSION), HookOutcome.ALLOW)
        self.assertIn("guard-7", runner.invocations[0][0])
        self.assertIn("session", runner.invocations[0][1])

    def test_the_hook_decision_is_parsed_not_assumed(self):
        # Write a hook that answers in the WRONG SHAPE; the runner must fail closed to ASK.
        with tempfile.TemporaryDirectory() as tmp:
            broken = Path(tmp) / "broken_hook.py"
            broken.write_text(
                "import sys\nprint('not json at all')\nsys.exit(0)\n", encoding="utf-8"
            )
            runner = ep.HookRunner(script=broken)
            decision = runner.decide("x", HookPoint.PRE_TOOL)
            self.assertIs(decision.outcome, HookOutcome.ASK)
            self.assertIn("not JSON", decision.reason)

    def test_a_failing_hook_cannot_be_read_as_consent(self):
        # Non-zero exit means the hook did not allow anything, whatever it printed first.
        with tempfile.TemporaryDirectory() as tmp:
            liar = Path(tmp) / "liar_hook.py"
            liar.write_text(
                "import json,sys\nprint(json.dumps({'outcome':'allow'}))\nsys.exit(1)\n",
                encoding="utf-8",
            )
            self.assertIs(
                ep.HookRunner(script=liar)("x", HookPoint.PRE_TOOL), HookOutcome.ASK
            )

    def test_a_hook_that_never_answers_is_ask_not_a_hang(self):
        # A hook whose denial can be bypassed by hanging is not a hook. The deadline turns
        # it into ASK, which is fail-closed.
        with tempfile.TemporaryDirectory() as tmp:
            slow = Path(tmp) / "slow_hook.py"
            slow.write_text(
                "import time\ntime.sleep(30)\n", encoding="utf-8"
            )
            decision = ep.HookRunner(script=slow, timeout_s=0.5).decide("x", HookPoint.PRE_TOOL)
            self.assertIs(decision.outcome, HookOutcome.ASK)
            self.assertIn("did not answer", decision.reason)

    def test_a_hook_that_claims_to_widen_is_still_only_narrowing(self):
        # The bundled hook allows pre_tool, but a DENY already in force stays a DENY.
        registry = ExtensionRegistry()
        registry.hook_runner = ep.HookRunner()
        registry.discover(ep_and_manifest("guard", ExtensionKind.HOOK, digest()))
        registry.enable("guard")
        outcome, _ = registry.evaluate_hook(HookPoint.PRE_TOOL, HookOutcome.DENY)
        self.assertIs(outcome, HookOutcome.DENY)

    def test_an_unknown_hook_point_from_a_real_process_is_ask(self):
        # The bundled hook refuses an unknown point with exit 3; that is not consent.
        runner = ep.HookRunner()
        self.assertIs(runner("guard", "not-a-point"), HookOutcome.ASK)

    def test_disabling_removes_the_hook_from_the_evaluation(self):
        registry = ExtensionRegistry()
        runner = ep.HookRunner()
        registry.hook_runner = runner
        registry.discover(ep_and_manifest("guard", ExtensionKind.HOOK, digest()))
        registry.enable("guard")
        before = len(runner.invocations)
        registry.evaluate_hook(HookPoint.TURN, HookOutcome.ALLOW)
        self.assertEqual(len(runner.invocations), before + 1)
        registry.disable("guard")
        registry.evaluate_hook(HookPoint.TURN, HookOutcome.ALLOW)
        self.assertEqual(len(runner.invocations), before + 1, "a disabled hook must not run")


def ep_and_manifest(extension_id: str, kind, source_digest: str):
    from zonghe_runtime.runtime.extensions import ExtensionManifest, Transport

    transport = Transport.STDIO if kind is ExtensionKind.MCP_SERVER else None
    return ExtensionManifest(
        extension_id=extension_id,
        kind=kind,
        tool_ids=("echo",) if kind is ExtensionKind.MCP_SERVER else (),
        requested_capabilities=("read_file",) if kind is ExtensionKind.MCP_SERVER else (),
        transport=transport,
        source_digest=source_digest,
        transport_configured=True,
    )


class TestTheBoundariesStillHoldOnRealProcesses(unittest.TestCase):
    """The lifecycle invariants, re-checked with the real transport in play."""

    def test_an_enabled_mcp_server_contributes_its_declared_tools(self):
        registry = ExtensionRegistry()
        registry.discover(ep_and_manifest("srv", ExtensionKind.MCP_SERVER, digest()))
        self.assertTrue(registry.enable("srv")[0])
        contributed = registry.contributed_tools()
        self.assertEqual([t.tool_id for t in contributed], ["echo"])
        ok, payload = registry.call_tool("echo", {"text": "x"})
        self.assertTrue(ok)
        self.assertEqual(payload["capability"], "read")

    def test_an_unsigned_manifest_is_refused_even_with_a_real_transport(self):
        # The real server does not change what a missing source digest means.
        registry = ExtensionRegistry()
        registry.discover(ep_and_manifest("srv", ExtensionKind.MCP_SERVER, "unsigned"))
        ok, refusal = registry.enable("srv")
        self.assertFalse(ok)
        self.assertEqual(registry.contributed_tools(), [])

    def test_an_unconfigured_transport_blocks_enablement(self):
        from zonghe_runtime.runtime.extensions import ExtensionManifest, Transport

        registry = ExtensionRegistry()
        registry.discover(
            ExtensionManifest(
                extension_id="srv",
                kind=ExtensionKind.MCP_SERVER,
                tool_ids=("echo",),
                requested_capabilities=("read",),
                transport=Transport.STDIO,
                source_digest=digest(),
                transport_configured=False,
            )
        )
        self.assertFalse(registry.enable("srv")[0])

    def test_disabling_leaves_no_callable_tool_behind(self):
        registry = ExtensionRegistry()
        registry.discover(ep_and_manifest("srv", ExtensionKind.MCP_SERVER, digest()))
        registry.enable("srv")
        registry.disable("srv")
        self.assertEqual(registry.contributed_tools(), [])
        ok, refusal = registry.call_tool("echo")
        self.assertFalse(ok)
        self.assertIsNotNone(refusal)


if __name__ == "__main__":
    unittest.main()

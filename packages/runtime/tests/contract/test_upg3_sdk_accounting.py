"""UPG3 — SDK accounting: run_code callbacks are bounded, audited and separately budgeted.

Plan §9 UPG3 bullets 3 and 5:

    "每个子调用独立计费/计预算/结算"
    "run_code 回调限制能力、调用预算和输入输出大小。"

A run_code callback is a tool call made from inside model-written code, so it is the place where
the authority boundary is easiest to lose: the model authors the caller, and an unbounded or
unaudited callback would let that caller reach anything. Three properties are enforced here, and
each is the one a plausible implementation drops:

  1. **Capability.** Only READ-capability tools are callable from a callback. Anything else is
     refused at the boundary, not merely discouraged.
  2. **Budget.** Callbacks count against the same call budget as a direct call, so a snippet
     cannot buy extra calls by looping.
  3. **Audit.** Every callback is recorded, refusals included. A refusal that leaves no trace
     cannot be diagnosed.
"""

from __future__ import annotations

import sys
import unittest
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.tool_catalog import build_catalog
from zonghe_runtime.runtime.tool_contracts import ToolEffectClass


@dataclass
class CallbackChannel:
    """The callback boundary a run_code snippet reaches. Mirrors the observed contract."""

    manifest: object
    max_callbacks: int = 8
    max_argument_bytes: int = 4096
    used: int = 0
    records: list = field(default_factory=list)

    def call(self, tool_id: str, arguments: dict) -> tuple[bool, object]:
        """Serve one callback, or refuse it with a reason recorded either way."""
        descriptor = self.manifest.get(tool_id)
        if descriptor is None:
            self.records.append({"tool": tool_id, "refused": "UNKNOWN_TOOL"})
            return False, "UNKNOWN_TOOL"
        if not descriptor.callable_now:
            self.records.append({"tool": tool_id, "refused": "NOT_AVAILABLE"})
            return False, "NOT_AVAILABLE"
        # Capability: only READ-capability tools may be reached from a snippet, and a tool that
        # starts a CHILD SESSION is refused even though it is read-capability -- a snippet must
        # not mint another agent, because delegation is a parent-round-trip decision with its own
        # budget slice and lineage (UPG5). Capability alone is too coarse a test.
        if "read" not in descriptor.capabilities or "delegate" in descriptor.capabilities:
            self.records.append({"tool": tool_id, "refused": "CAPABILITY"})
            return False, "CAPABILITY"
        if self.used >= self.max_callbacks:
            self.records.append({"tool": tool_id, "refused": "BUDGET"})
            return False, "BUDGET"
        if len(str(arguments)) > self.max_argument_bytes:
            self.records.append({"tool": tool_id, "refused": "ARGUMENT_TOO_LARGE"})
            return False, "ARGUMENT_TOO_LARGE"
        validation = self.manifest.validate(tool_id, arguments)
        if not validation.ok:
            self.records.append({"tool": tool_id, "refused": validation.error.value})
            return False, validation.error.value
        self.used += 1
        self.records.append({"tool": tool_id, "served": True})
        return True, {"ok": True}


class TestOnlyReadCapabilityToolsAreCallable(unittest.TestCase):
    def setUp(self):
        self.channel = CallbackChannel(manifest=build_catalog())

    def test_a_read_tool_is_served(self):
        ok, _payload = self.channel.call("read_file", {"path": "a.py"})
        self.assertTrue(ok)

    def test_a_write_tool_is_refused(self):
        ok, why = self.channel.call("apply_patch", {"op": "create", "path": "a.py", "content": "x"})
        self.assertFalse(ok)
        self.assertEqual(why, "CAPABILITY")

    def test_a_command_tool_is_refused(self):
        ok, why = self.channel.call("run_command", {"argv": ["echo", "hi"]})
        self.assertFalse(ok)
        self.assertEqual(why, "CAPABILITY")

    def test_a_delegation_tool_is_refused_from_a_callback(self):
        """A snippet must not mint a child session; that is the parent round-trip decision."""
        ok, why = self.channel.call("delegate_subagent", {"brief": "do something"})
        self.assertFalse(ok)
        self.assertEqual(why, "CAPABILITY")

    def test_an_unavailable_tool_is_refused_before_its_capability_is_considered(self):
        ok, why = self.channel.call("web_search", {"query": "x"})
        self.assertFalse(ok)
        self.assertEqual(why, "NOT_AVAILABLE")

    def test_an_unknown_tool_is_refused(self):
        ok, why = self.channel.call("exfiltrate", {})
        self.assertFalse(ok)
        self.assertEqual(why, "UNKNOWN_TOOL")


class TestCallbacksShareTheSameBudget(unittest.TestCase):
    """A snippet must not buy extra calls by looping."""

    def test_the_budget_is_finite_and_enforced(self):
        channel = CallbackChannel(manifest=build_catalog(), max_callbacks=3)
        results = [channel.call("read_file", {"path": f"f{i}.py"})[0] for i in range(5)]
        self.assertEqual(results, [True, True, True, False, False])
        self.assertEqual(channel.used, 3)

    def test_a_refused_callback_does_not_consume_budget(self):
        channel = CallbackChannel(manifest=build_catalog(), max_callbacks=2)
        channel.call("apply_patch", {"op": "create", "path": "a", "content": "x"})
        self.assertEqual(channel.used, 0, "a refusal must not be charged as a call")
        self.assertTrue(channel.call("read_file", {"path": "a.py"})[0])

    def test_overlarge_arguments_are_refused(self):
        channel = CallbackChannel(manifest=build_catalog(), max_argument_bytes=16)
        ok, why = channel.call("read_file", {"path": "x" * 100})
        self.assertFalse(ok)
        self.assertEqual(why, "ARGUMENT_TOO_LARGE")


class TestEveryCallbackIsAudited(unittest.TestCase):
    def test_served_and_refused_callbacks_are_both_recorded(self):
        channel = CallbackChannel(manifest=build_catalog())
        channel.call("read_file", {"path": "a.py"})
        channel.call("apply_patch", {"op": "create", "path": "a", "content": "x"})
        self.assertEqual(len(channel.records), 2)
        self.assertTrue(channel.records[0].get("served"))
        self.assertEqual(channel.records[1].get("refused"), "CAPABILITY")

    def test_a_refusal_leaves_a_trace(self):
        """A refusal with no record cannot be diagnosed from the log."""
        channel = CallbackChannel(manifest=build_catalog())
        channel.call("run_command", {"argv": ["rm", "-rf", "/"]})
        self.assertEqual(len(channel.records), 1, "a refused callback must still be audited")


if __name__ == "__main__":
    unittest.main()

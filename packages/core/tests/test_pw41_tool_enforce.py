"""PW-4.1: TOOL_POLICY enforcement (TOOL_ENFORCE, kill-switch default OFF).

ADR-0047 declared ``timeout_s`` / ``max_output_bytes`` / ``needs_approval`` on
every policy row and said plainly that declaring is not enforcing. This
package makes them real behind the frozen TOOL_ENFORCE kill-switch:

1. Flag OFF (default): the run-level ceilings keep deciding exactly as today
   -- an invocation's timeout is ``min(arg, runtime cap)`` and no policy
   number participates. Byte-identical behavior.
2. Flag ON: each invocation's effective ceiling is the MINIMUM of the caller
   argument, the runtime cap, and the tool's policy row. A policy row can
   therefore only TIGHTEN -- it can never widen what the runtime already
   allows (the one-way discipline the policy table already relies on).
3. Flag ON + ``needs_approval=True``: a call the profile would otherwise
   ALLOW is escalated to the approval PROMPT flow (the existing authorize
   decision point decides; no second authority).
4. A policy row with ``needs_approval=True`` never applies when the flag is
   off, and ``needs_approval=False`` rows are never escalated.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from veritas.campaign_flags import flag_by_name, resolve_flag
from veritas.tools import TOOL_POLICY, ToolRuntime


class FlagTests(unittest.TestCase):
    def test_tool_enforce_ships_off(self):
        spec = flag_by_name("TOOL_ENFORCE")
        self.assertFalse(spec.default)
        self.assertFalse(resolve_flag(spec, environ={}))
        self.assertTrue(resolve_flag(spec, environ={"VERITAS_SWITCH_TOOL_ENFORCE": "1"}))


class CeilingTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="pw41-")
        self.root = Path(self._tmp.name)
        (self.root / "a.md").write_bytes(b"x\n")

    def tearDown(self):
        self._tmp.cleanup()

    def _runtime(self, *, enforce: bool, command_timeout: int = 600, output_bytes: int = 999_999) -> ToolRuntime:
        runtime = ToolRuntime(
            self.root,
            allow_commands=True,
            max_command_timeout_s=command_timeout,
            max_command_output_bytes=output_bytes,
        )
        runtime.tool_enforce = enforce
        return runtime

    def test_flag_off_keeps_the_run_level_ceiling(self):
        runtime = self._runtime(enforce=False)
        self.assertEqual(runtime._effective_timeout("run_command", 60), 60)
        self.assertEqual(runtime._effective_timeout("run_command", 600), 600)

    def test_flag_on_tightens_to_the_policy_row(self):
        runtime = self._runtime(enforce=True, command_timeout=600)
        # run_command policy declares 300: a 600s request is clamped to 300,
        # a 60s request stays 60 (policy only tightens).
        self.assertEqual(runtime._effective_timeout("run_command", 600), 300)
        self.assertEqual(runtime._effective_timeout("run_command", 60), 60)

    def test_flag_on_never_widens_past_the_runtime_cap(self):
        runtime = self._runtime(enforce=True, command_timeout=100)
        self.assertEqual(runtime._effective_timeout("run_command", 600), 100)

    def test_needs_approval_escalates_an_allowed_call_into_the_prompt_flow(self):
        from veritas.permission_profile import Capability, PermissionProfileV2, PermissionRule

        profile = PermissionProfileV2(rules=[
            PermissionRule(capabilities=[Capability("read"), Capability("command")], authorization="allow")
        ])
        enforcing = ToolRuntime(self.root, allow_commands=True, permission_profile=profile)
        enforcing.tool_enforce = True
        refused = enforcing.authorize("run_command", {"argv": ["python", "-c", "1"]})
        self.assertIsNotNone(refused, "run_command declares needs_approval: it must ask, not run")
        self.assertEqual(refused.error_class, "APPROVAL_REQUIRED")
        self.assertIn("approval_id", refused.data)
        # flag OFF: the same profile ALLOWS it outright (the frozen behavior)
        frozen = ToolRuntime(self.root, allow_commands=True, permission_profile=profile)
        self.assertIsNone(frozen.authorize("run_command", {"argv": ["python", "-c", "1"]}))
        # a needs_approval=False tool is never escalated even when enforcing
        self.assertIsNone(enforcing.authorize("read_file", {"path": "a.md"}, resource="a.md"))

    def test_output_ceiling_is_the_min_of_three(self):
        runtime = self._runtime(enforce=True, output_bytes=50_000)
        self.assertEqual(runtime._effective_output_bytes("run_command"), 50_000)
        runtime_wide = self._runtime(enforce=True, output_bytes=999_999)
        self.assertEqual(runtime_wide._effective_output_bytes("run_command"), TOOL_POLICY["run_command"].max_output_bytes)
        off = self._runtime(enforce=False, output_bytes=999_999)
        self.assertEqual(off._effective_output_bytes("run_command"), 999_999)


if __name__ == "__main__":
    unittest.main()

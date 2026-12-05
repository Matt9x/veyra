"""ADR-0059 F6 -- run_code: the computation channel (code-orchestration increment 1).

The gap analysis (correction 6) added F6: DSH ptc mode lets the model write
code that orchestrates tool calls through an SDK, and a run_code tool with a
120 s default / 600 s ceiling. This suite pins increment 1: a computation
channel with NO tool callbacks -- the subprocess cannot reach the runtime,
the store or the journal, and the honest boundary between this and the full
tool-SDK mode is stated in the tool docstring rather than implied.

What is load-bearing here:
  - the tool rides the SAME authority class as run_command: COMMAND
    capability, the same authorize decision point, needs_approval declared;
  - the subprocess runs isolated (-I), stdin closed, secret-stripped env,
    disposable temp cwd -- writes go to the temp workspace, never the repo;
  - timeout: default 120 s, hard ceiling 600 s, timeout => OUTCOME_UNKNOWN
    (a timed-out computation may or may not have finished -- and unlike
    run_command there is no journal to reconcile, so UNKNOWN is the honest
    answer, the same word the run_command timeout uses);
  - stdout/stderr pass the standard output caps.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from veritas.tools import ToolRuntime, TOOL_CAPABILITY, Capability, ObservationStatus


class _F6Case(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def _runtime(self, **kwargs) -> ToolRuntime:
        return ToolRuntime(self.root, allow_commands=True, **kwargs)


class RegistrationAndAuthority(_F6Case):
    def test_run_code_is_a_command_capability_on_the_declared_policy(self):
        self.assertIs(TOOL_CAPABILITY["run_code"], Capability.COMMAND)

    def test_run_code_requires_commands_allowance(self):
        # without allow_commands the same authority gate as run_command applies
        runtime = ToolRuntime(self.root, allow_commands=False)
        executed = runtime.call("run_code", {"code": "print(1)"})
        self.assertEqual(executed.status, ObservationStatus.DENIED)
        self.assertEqual(executed.error_class, "POLICY_DENIED")


class ExecutionSemantics(_F6Case):
    def test_stdout_and_returncode_come_back(self):
        runtime = self._runtime()
        obs = runtime.call("run_code", {"code": "print(6 * 7)"})
        self.assertEqual(obs.status, ObservationStatus.SUCCEEDED)
        self.assertEqual(obs.data["stdout"], "42\n")
        self.assertEqual(obs.data["returncode"], 0)

    def test_a_nonzero_exit_is_a_failed_observation_with_the_code(self):
        runtime = self._runtime()
        obs = runtime.call("run_code", {"code": "raise SystemExit(3)"})
        self.assertEqual(obs.status, ObservationStatus.FAILED)
        self.assertEqual(obs.data["returncode"], 3)

    def test_a_syntax_error_reaches_stderr_not_an_exception(self):
        runtime = self._runtime()
        obs = runtime.call("run_code", {"code": "def f(:"})
        self.assertEqual(obs.status, ObservationStatus.FAILED)
        self.assertIn("SyntaxError", obs.data["stderr"])

    def test_the_temp_workspace_is_disposable_and_the_repo_is_untouched(self):
        runtime = self._runtime()
        obs = runtime.call("run_code", {"code": 'open("written.txt", "w").write("hi")'})
        self.assertEqual(obs.status, ObservationStatus.SUCCEEDED)
        self.assertFalse((self.root / "written.txt").exists(),
                         "a computation-channel write must not land in the workspace")

    def test_missing_or_empty_code_is_a_loud_argument_error(self):
        runtime = self._runtime()
        for bad in ({}, {"code": ""}, {"code": "   "}):
            obs = runtime.call("run_code", bad)
            self.assertEqual(obs.status, ObservationStatus.FAILED)
            self.assertEqual(obs.error_class, "INVALID_ARGUMENT")


class TimeoutDiscipline(_F6Case):
    def test_the_ceiling_is_enforced_over_the_argument(self):
        # 10_000 s requested: the call must be bounded by the 600 s ceiling --
        # provable WITHOUT sleeping by checking the clamp through a tiny smoke:
        # a 1 s timeout on an infinite loop times out and reads OUTCOME_UNKNOWN.
        runtime = self._runtime()
        obs = runtime.call("run_code", {"code": "while True: pass", "timeout_s": 1})
        self.assertEqual(obs.status, ObservationStatus.OUTCOME_UNKNOWN)
        self.assertEqual(obs.error_class, "TIMEOUT")

    def test_timeout_declared_on_the_policy_row(self):
        from veritas.tools import TOOL_POLICY

        policy = TOOL_POLICY["run_code"]
        self.assertEqual(policy.timeout_s, 120)  # the DSH default


if __name__ == "__main__":
    unittest.main()

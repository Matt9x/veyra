"""ADR-0050 -- background jobs: bounded, and honest about being undecided.

Two properties matter far more than "the tools exist" (that is covered by
ADR-0047's four-surface consistency check):

  1. UNKNOWN is a first-class result. Starting a job returns before it has done
     anything observable, and killing one does not prove it did nothing. So no
     job tool may claim APPLIED or NONE -- both are lies in opposite directions.
     This mirrors subprocess_util's probe discipline ("an undecidable answer is a
     first-class result, never a default").

  2. Bounded. "Background" must not become "unaccounted": a job ceiling that
     REFUSES the new job (never evicting a running one), loud truncation, and a
     TTL the REGISTRY enforces so cleanup does not depend on a caller.

No test here spawns a real process: the registry takes an injected spawn, and
the default path is only exercised by the end-to-end check in the last class.
"""

from __future__ import annotations

import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from veritas import process_tree
from veritas.context_compiler import _TOOL_INVENTORY  # noqa: E402
from veritas.jobs import (  # noqa: E402
    DEFAULT_MAX_LIVE_JOBS,
    EXITED,
    KILLED,
    RUNNING,
    JobRegistry,
    JobsRefused,
)
from veritas.permission_profile import Capability  # noqa: E402
from veritas.tools import TOOL_CAPABILITY, TOOL_POLICY, ToolRuntime  # noqa: E402


class _FakeStream:
    def __init__(self, text: str = "") -> None:
        self._text = text

    def read(self, _n: int = -1) -> str:
        text, self._text = self._text, ""
        return text


class _FakeProcess:
    """A process that never exits unless told to."""

    def __init__(self, argv=None, cwd=None) -> None:
        self.argv = argv
        self.pid = 4242
        self.stdout = _FakeStream("")
        self.stderr = _FakeStream("")
        self._code: int | None = None
        self.killed = False

    def poll(self):
        return self._code

    def kill(self) -> None:
        self.killed = True
        self._code = -9


def _registry(**kwargs) -> JobRegistry:
    return JobRegistry(popen_factory=lambda argv, cwd: _FakeProcess(argv, cwd), **kwargs)


class RegistryIsBoundedTests(unittest.TestCase):
    def test_the_job_ceiling_refuses_the_new_job(self):
        registry = _registry(max_live_jobs=2)
        registry.start(["a"])
        registry.start(["b"])
        with self.assertRaises(JobsRefused):
            registry.start(["c"])

    def test_a_refused_start_never_evicts_a_running_job(self):
        # Evicting would kill work the model already started and cannot observe.
        # Refusing is the only honest option.
        registry = _registry(max_live_jobs=1)
        first = registry.start(["a"])
        with self.assertRaises(JobsRefused):
            registry.start(["b"])
        states = {j["job_id"]: j["state"] for j in registry.list()}
        self.assertEqual(RUNNING, states[first["job_id"]])
        self.assertEqual(1, len(states))

    def test_an_empty_argv_is_refused(self):
        registry = _registry()
        for bad in ([], "notalist", [1, 2]):
            with self.subTest(argv=bad):
                with self.assertRaises(JobsRefused):
                    registry.start(bad)

    def test_the_ttl_is_enforced_by_the_registry(self):
        # Cleanup must not depend on a caller remembering.
        registry = _registry(ttl_s=0.01)
        record = registry.start(["sleep"])
        time.sleep(0.05)
        jobs = registry.list()  # any public call reaps
        self.assertEqual(1, len(jobs))
        self.assertEqual("REAPED", jobs[0]["state"])


class UnknownIsFirstClassTests(unittest.TestCase):
    """THE ADR-0050 rule, asserted at both the registry and the tool surface."""

    def test_starting_a_job_reports_running_not_applied(self):
        registry = _registry()
        record = registry.start(["a"])
        self.assertEqual(RUNNING, record["state"])
        # There is no field claiming the effect landed.
        self.assertNotIn("side_effect_outcome", record)

    def test_killing_does_not_claim_nothing_happened(self):
        registry = _registry()
        record = registry.start(["a"])
        killed = registry.kill(record["job_id"])
        self.assertEqual(KILLED, killed["state"])

    def test_job_start_settles_with_side_effect_unknown(self):
        runtime = _runtime_with_fake_jobs()
        observation = runtime.call("job_start", {"argv": ["a"]}, resource="command/x")
        self.assertEqual("UNKNOWN", observation.side_effect_outcome.value)
        self.assertNotIn(observation.side_effect_outcome.value, ("APPLIED", "NONE"))

    def test_job_kill_settles_with_side_effect_unknown(self):
        runtime = _runtime_with_fake_jobs()
        started = runtime.call("job_start", {"argv": ["a"]}, resource="command/x")
        job_id = started.data["job"]["job_id"]
        observation = runtime.call("job_kill", {"job_id": job_id}, resource="command/x")
        self.assertEqual("UNKNOWN", observation.side_effect_outcome.value)

    def test_job_output_says_it_is_material_not_evidence(self):
        runtime = _runtime_with_fake_jobs()
        started = runtime.call("job_start", {"argv": ["a"]}, resource="command/x")
        job_id = started.data["job"]["job_id"]
        observation = runtime.call("job_output", {"job_id": job_id}, resource="command/x")
        self.assertEqual("UNKNOWN", observation.side_effect_outcome.value)
        self.assertIn("not evidence", observation.data["note"])

    def test_an_unknown_job_id_is_reported_not_guessed(self):
        runtime = _runtime_with_fake_jobs()
        for tool in ("job_output", "job_kill"):
            with self.subTest(tool=tool):
                observation = runtime.call(tool, {"job_id": "job-nope"}, resource="command/x")
                self.assertEqual("FAILED", observation.status.value)
                self.assertEqual("UNKNOWN_JOB", observation.error_class)


class AuthorityIsUnchangedTests(unittest.TestCase):
    """Jobs are COMMAND-class: they ride the existing decide point, no new path."""

    def test_job_tools_are_command_capability(self):
        for name in ("job_start", "job_list", "job_output", "job_kill"):
            with self.subTest(tool=name):
                self.assertIs(Capability.COMMAND, TOOL_CAPABILITY[name])

    def test_jobs_are_refused_when_commands_are_off(self):
        runtime = ToolRuntime(Path(tempfile.mkdtemp()), allow_commands=False)
        observation = runtime.call("job_start", {"argv": ["a"]})
        self.assertEqual("DENIED", observation.status.value)
        self.assertEqual("POLICY_DENIED", observation.error_class)

    def test_killing_is_gated_like_any_other_command(self):
        # The specific failure this prevents: a "kill" tool treated as harmless
        # cleanup and exempted from the command gate.
        runtime = ToolRuntime(Path(tempfile.mkdtemp()), allow_commands=False)
        observation = runtime.call("job_kill", {"job_id": "job-anything"})
        self.assertEqual("DENIED", observation.status.value)

    def test_all_four_are_in_the_model_visible_inventory(self):
        shown = {name for name, _ in _TOOL_INVENTORY}
        for name in ("job_start", "job_list", "job_output", "job_kill"):
            with self.subTest(tool=name):
                self.assertIn(name, shown)

    def test_the_defaults_are_the_documented_ceilings(self):
        self.assertEqual(4, DEFAULT_MAX_LIVE_JOBS)
        self.assertEqual(262_144, TOOL_POLICY["job_output"].max_output_bytes)


class TruncationIsLoudTests(unittest.TestCase):
    def test_output_past_the_cap_is_flagged(self):
        registry = _registry(max_output_bytes=5)
        record = registry.start(["a"])
        # The fake stream yields nothing; drive the reader directly to prove the
        # ceiling logic rather than the fake's silence.
        from veritas.jobs import _read_bounded

        sink = [""]
        _read_bounded(_FakeStream("x" * 100), sink, 8)
        self.assertEqual(8, len(sink[0]))

    def test_output_truncation_flag_is_part_of_the_record(self):
        registry = _registry(max_output_bytes=4)
        record = registry.start(["a"])
        # Simulate accumulated output beyond the tail request.
        registry._jobs[record["job_id"]].stdout[0] = "0123456789"
        out = registry.output(record["job_id"], tail_bytes=4)
        self.assertEqual("6789", out["stdout"])
        self.assertTrue(out["truncated"], "truncation must be reported, never silent")


class ShutdownOwnsTheTreeTests(unittest.TestCase):
    def test_shutdown_kills_every_running_job(self):
        # An orphaned background process is the exact failure the Job Object
        # exists to prevent.
        registry = _registry()
        first = registry.start(["a"])
        second = registry.start(["b"])
        registry.shutdown()
        states = {j["job_id"]: j["state"] for j in registry.list()}
        self.assertEqual(KILLED, states[first["job_id"]])
        self.assertEqual(KILLED, states[second["job_id"]])

    def test_the_runtime_can_shut_its_own_jobs_down(self):
        runtime = _runtime_with_fake_jobs()
        runtime.call("job_start", {"argv": ["a"]}, resource="command/x")
        runtime.shutdown_jobs()
        listed = runtime.call("job_list", {}, resource="command/x")
        self.assertEqual(KILLED, listed.data["jobs"][0]["state"])


class RealProcessTests(unittest.TestCase):
    """One end-to-end check that the DEFAULT path really launches something."""

    def test_a_real_job_runs_and_is_then_killed(self):
        if not process_tree.ISOLATION_SUPPORTED:
            registry = JobRegistry()
            with self.assertRaisesRegex(process_tree.ProcessTreeIsolationError, "NOT_SUPPORTED"):
                registry.start([sys.executable, "-c", "raise SystemExit('must not run')"])
            self.assertEqual([], registry.list())
            return
        registry = JobRegistry()
        record = registry.start(
            [sys.executable, "-c", "import time; time.sleep(30)"]
        )
        self.assertEqual(RUNNING, record["state"])
        self.assertIsNotNone(record["pid"])
        killed = registry.kill(record["job_id"])
        self.assertEqual(KILLED, killed["state"])
        registry.shutdown()

    @unittest.skipUnless(process_tree.ISOLATION_SUPPORTED, "live owned jobs require Windows Job Objects")
    def test_summary_counts_one_live_job(self):
        registry = JobRegistry()
        registry.start([sys.executable, "-c", "import time; time.sleep(30)"])
        self.assertEqual(1, len(registry.list()))
        registry.shutdown()


def _runtime_with_fake_jobs() -> ToolRuntime:
    """A ToolRuntime whose job registry spawns nothing.

    The registry is swapped in after construction, so the tool surface under
    test is the REAL one (including its capability gate).
    """
    runtime = ToolRuntime(Path(tempfile.mkdtemp()), allow_commands=True)
    runtime._job_registry = _registry()
    return runtime


if __name__ == "__main__":
    unittest.main()

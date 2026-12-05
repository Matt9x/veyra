"""UPG3 - background jobs: a bounded registry, and the three questions it answers.

A background job is the one tool family whose effect OUTLIVES the call that started it, which makes
three properties load-bearing rather than decorative:

  * a CEILING, which refuses the NEW job rather than evicting a running one;
  * a TTL, reaped on every entry point, so an abandoned job cannot outlive it; and
  * a SHUTDOWN, without which a job outlives the run that started it and becomes an orphan.

Each has a negative control below. The registry takes an injected `popen_factory` so the ceiling,
TTL and shutdown tests exercise the real registry logic without spawning anything -- while the
reclamation test uses a REAL process, because that is the property that cannot be faked.
"""

from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path
from tempfile import mkdtemp

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from zonghe_runtime.runtime.jobs import (
    EXITED,
    KILLED,
    REAPED,
    RUNNING,
    JobRegistry,
    JobsRefused,
)
from zonghe_runtime.runtime.tool_adapters import (
    JobKillAdapter,
    JobListAdapter,
    JobOutputAdapter,
    JobStartAdapter,
)
from zonghe_runtime.runtime.tools import ToolInvocation


class _FakeProcess:
    """A process stand-in for the ceiling/TTL tests: no spawn, controllable exit."""

    def __init__(self, argv, cwd):
        self.argv = argv
        self.pid = 4242
        self.stdout = None
        self.stderr = None
        self._code = None
        self.killed = False

    def poll(self):
        return self._code

    def kill(self):
        self.killed = True
        self._code = -9


def _factory(argv, cwd):
    return _FakeProcess(argv, cwd)


def _invocation(**args) -> ToolInvocation:
    return ToolInvocation(attempt_id="j1", tool_id="t", args_digest="d", args=args)


class TestTheCeilingRefusesTheNewJob(unittest.TestCase):
    def test_the_oldest_job_is_not_evicted_to_make_room(self):
        """Evicting would kill work the model already started and can no longer observe."""
        registry = JobRegistry(
            workspace_root=Path(mkdtemp()), max_live_jobs=2, popen_factory=_factory
        )
        first = registry.start(["git", "status"])
        registry.start(["git", "status"])

        with self.assertRaises(JobsRefused) as caught:
            registry.start(["git", "status"])

        self.assertIn("ceiling reached", str(caught.exception))
        self.assertEqual(len(registry.list()), 2, "a running job was evicted to make room")
        self.assertEqual(
            [j for j in registry.list() if j["job_id"] == first["job_id"]][0]["state"],
            RUNNING,
            "the first job was killed by the third start",
        )

    def test_a_finished_job_frees_a_slot(self):
        registry = JobRegistry(
            workspace_root=Path(mkdtemp()), max_live_jobs=1, popen_factory=_factory
        )
        registry.start(["git", "status"])
        for job in registry._jobs.values():
            job.process._code = 0

        registry.start(["git", "status"])

        self.assertEqual(len([j for j in registry.list() if j["state"] == RUNNING]), 1)

    def test_a_bad_argv_is_refused_before_any_spawn(self):
        spawned: "list" = []

        def spy(argv, cwd):
            spawned.append(argv)
            return _FakeProcess(argv, cwd)

        registry = JobRegistry(workspace_root=Path(mkdtemp()), popen_factory=spy)

        for bad in ([], "git status", [1, 2]):
            with self.subTest(argv=bad):
                with self.assertRaises(JobsRefused):
                    registry.start(bad)
        self.assertEqual(spawned, [])


class TestTheTtlReapsAnAbandonedJob(unittest.TestCase):
    def test_an_expired_job_is_terminated_on_the_next_entry_point(self):
        registry = JobRegistry(
            workspace_root=Path(mkdtemp()), ttl_s=0.0, popen_factory=_factory
        )
        registry.start(["git", "status"])

        listing = registry.list()

        self.assertEqual(listing[0]["state"], REAPED, "an expired job was not reaped")

    def test_reaping_terminates_the_process(self):
        """Reaping must actually kill, not just relabel."""
        registry = JobRegistry(
            workspace_root=Path(mkdtemp()), ttl_s=0.0, popen_factory=_factory
        )
        registry.start(["git", "status"])
        process = list(registry._jobs.values())[0].process

        registry.list()

        self.assertTrue(process.killed, "the reaped job process was left running")


class TestShutdownLeavesNothingRunning(unittest.TestCase):
    def test_shutdown_kills_every_live_job(self):
        registry = JobRegistry(workspace_root=Path(mkdtemp()), popen_factory=_factory)
        registry.start(["git", "status"])
        registry.start(["git", "status"])
        processes = [job.process for job in registry._jobs.values()]

        registry.shutdown()

        self.assertTrue(all(p.killed for p in processes))
        self.assertEqual([j for j in registry.list() if j["state"] == RUNNING], [])


class TestTheToolAdapters(unittest.TestCase):
    def setUp(self):
        self.root = Path(mkdtemp())
        self.registry = JobRegistry(workspace_root=self.root, popen_factory=_factory)
        self.start = JobStartAdapter(workspace_root=self.root, registry=self.registry)
        self.listing = JobListAdapter(workspace_root=self.root, registry=self.registry)
        self.output = JobOutputAdapter(workspace_root=self.root, registry=self.registry)
        self.kill = JobKillAdapter(workspace_root=self.root, registry=self.registry)

    def test_start_returns_a_record_with_a_receipt(self):
        outcome = self.start.invoke(_invocation(argv=["git", "status"]))

        self.assertFalse(outcome.failed)
        self.assertIn("job_start:job-", outcome.effect_receipt)
        self.assertIn("RUNNING", outcome.payload)

    def test_an_unlisted_program_is_refused_before_any_spawn(self):
        outcome = self.start.invoke(_invocation(argv=["curl", "http://example.com"]))

        self.assertTrue(outcome.failed)
        self.assertIn("not allow-listed", outcome.payload)
        self.assertEqual(outcome.effect_receipt, "")
        self.assertEqual(len(self.registry), 0, "a refused job was still registered")

    def test_an_unknown_job_id_is_a_refusal_not_an_empty_result(self):
        """`no such job` and `the job produced nothing` are different facts."""
        outcome = self.output.invoke(_invocation(job_id="job-nope"))

        self.assertTrue(outcome.failed)
        self.assertIn("no such job", outcome.payload)

    def test_kill_reports_the_terminated_state(self):
        started = self.start.invoke(_invocation(argv=["git", "status"]))
        job_id = started.payload.split('job_id": "')[1].split('"')[0]

        outcome = self.kill.invoke(_invocation(job_id=job_id))

        self.assertFalse(outcome.failed)
        self.assertIn(KILLED, outcome.payload)

    def test_list_reports_every_owned_job(self):
        self.start.invoke(_invocation(argv=["git", "status"]))
        self.start.invoke(_invocation(argv=["git", "status"]))

        outcome = self.listing.invoke(_invocation())

        self.assertIn("job-", outcome.payload)
        self.assertIn("job_list:2", outcome.effect_receipt)

    def test_a_cwd_outside_the_workspace_is_refused(self):
        outcome = self.start.invoke(_invocation(argv=["git", "status"], cwd="../elsewhere"))

        self.assertTrue(outcome.failed)
        self.assertEqual(outcome.effect_receipt, "")


class TestARealJobIsReclaimed(unittest.TestCase):
    """The one property that cannot be faked, so it uses a real process."""

    def test_a_real_job_is_killed_promptly(self):
        root = Path(mkdtemp())
        registry = JobRegistry(workspace_root=root)  # real spawn
        start = JobStartAdapter(workspace_root=root, registry=registry)
        kill = JobKillAdapter(workspace_root=root, registry=registry)

        started = start.invoke(
            _invocation(
                argv=[sys.executable, "-c", "import time; time.sleep(120)"],
            )
        )
        self.assertFalse(started.failed)
        job_id = started.payload.split('job_id": "')[1].split('"')[0]

        outcome = kill.invoke(_invocation(job_id=job_id))

        self.assertFalse(outcome.failed)
        self.assertIn(KILLED, outcome.payload)
        registry.shutdown()


if __name__ == "__main__":
    unittest.main()

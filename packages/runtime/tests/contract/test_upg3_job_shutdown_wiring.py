"""UPG3 - a closing session must not leave a background job behind.

The registry answers "how many may run", "what if nobody asks again" and "what happens at the
end" -- but the third answer only exists if something CALLS `shutdown()`. Without that call a job
outlives the run that started it and no registry can reach it again, which would make the ceiling,
the TTL and the job-object ownership all weaker than they read.

`RuntimeSession.close()` is the right owner: it already carries the same "no orphan child may
remain" discipline for the Core peer, and it is the object that owns the workspace.

The negative control is the one that matters here: removing the call leaves a REAL running process
behind, and this file notices.
"""

from __future__ import annotations

import os
import pathlib
import sys
import unittest
from pathlib import Path
from tempfile import mkdtemp

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

#: The same discovery the other session-level tests use: a SIBLING checkout of the Core, which the
#: Core client verifies before it will bind (`import veritas` must resolve to the named root).
CORE = pathlib.Path(
    os.environ.get(
        "ZONGHE_D3_TEST_CORE_ROOT",
        str(pathlib.Path(__file__).resolve().parents[2].parent / "core"),
    )
)
RUNTIME = pathlib.Path(__file__).resolve().parents[2]

from zonghe_runtime.runtime.tool_adapters import (
    _SHARED_JOB_REGISTRY,
    job_registry_for,
    shutdown_jobs_for,
)


class TestShuttingDownOneWorkspace(unittest.TestCase):
    def setUp(self):
        self.root = Path(mkdtemp())

    def tearDown(self):
        shutdown_jobs_for(self.root)

    def test_a_live_job_is_killed_and_the_registry_is_dropped(self):
        registry = job_registry_for(self.root)
        registry.start([sys.executable, "-c", "import time; time.sleep(120)"])

        killed = shutdown_jobs_for(self.root)

        self.assertEqual(killed, 1)
        self.assertEqual([j for j in registry.list() if j["state"] == "RUNNING"], [])
        self.assertNotIn(str(self.root.resolve()), _SHARED_JOB_REGISTRY)

    def test_shutting_down_twice_is_safe(self):
        """Disposal runs on every close path, including one after an earlier failure."""
        job_registry_for(self.root).start([sys.executable, "-c", "pass"])

        shutdown_jobs_for(self.root)

        self.assertEqual(shutdown_jobs_for(self.root), 0)

    def test_shutting_down_an_unknown_workspace_is_a_no_op(self):
        self.assertEqual(shutdown_jobs_for(Path(mkdtemp())), 0)

    def test_a_job_never_started_is_not_counted_as_killed(self):
        """A ceiling-only registry with no live job must not report a kill it did not make."""
        job_registry_for(self.root)

        self.assertEqual(shutdown_jobs_for(self.root), 0)


class TestTheSessionCloseReachesIt(unittest.TestCase):
    """The wiring, asserted by source AND by behaviour.

    A source assertion alone would pass on a call inside a dead branch, so the behavioural test
    below opens a real session and checks the registry is gone after `close()`.
    """

    def test_close_calls_shutdown_jobs_for(self):
        source = (
            Path(__file__).resolve().parents[2]
            / "src" / "zonghe_runtime" / "runtime" / "session.py"
        ).read_text(encoding="utf-8")

        self.assertIn("shutdown_jobs_for", source)
        close_body = source.split("def close(self)", 1)[1].split("def closed(self)", 1)[0]
        self.assertIn(
            "shutdown_jobs_for",
            close_body,
            "the job shutdown is not inside close(); a job started by this session would outlive it",
        )

    def test_a_closed_session_leaves_no_registry_behind(self):
        import json

        from zonghe_runtime.runtime.session import RuntimeSession

        workspace = Path(mkdtemp())
        workspace = Path(mkdtemp())
        # The same spec shape the other session-level tests use: a v2 TaskSpec whose criterion is
        # satisfiable by a file the session writes. The Core REFUSES a malformed one, which is how
        # this test found its first version.
        (workspace / "notes.txt").write_text("original\n", encoding="utf-8")
        workspace.joinpath("spec.json").write_text(
            json.dumps({
                "task_id": "upg3-shutdown",
                "spec_version": 2,
                "repo_root": workspace.as_posix(),
                "request": "leave no job behind",
                "success_conditions": [{
                    "criterion_id": "C-1",
                    "description": "d",
                    "evidence_method": "apply_patch",
                    "evidence_paths": ["notes.txt"],
                }],
            }),
            encoding="utf-8",
        )
        workspace.joinpath("operator-profile.json").write_text(
            json.dumps({"policy_version": "v2", "rules": [{"capabilities": ["read"], "authorization": "allow"}]}),
            encoding="utf-8",
        )
        session = RuntimeSession(
            core_root=CORE,
            runtime_root=RUNTIME,
            workspace=workspace,
            meta_root=workspace,
            permission_profile=workspace / "operator-profile.json",
            use_workspace_catalogue=True,
        )
        session.open(spec_ref="spec.json", idempotency_key="j1")
        job_registry_for(workspace).start([sys.executable, "-c", "import time; time.sleep(120)"])

        session.close()

        self.assertNotIn(
            str(workspace.resolve()),
            _SHARED_JOB_REGISTRY,
            "close() left a job registry (and therefore a running job) behind",
        )


if __name__ == "__main__":
    unittest.main()
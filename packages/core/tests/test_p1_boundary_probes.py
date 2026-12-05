"""P1 execution-boundary probes.

The upgrade plan's P1 release condition is explicit::

    越界、网络、子进程、审计篡改探针通过；失败不降级为全权限

These are those probes, driven through the **product** surface
(`ToolRuntime.call` / `require_store_outside_repo` / `cli.main`), not through the
primitives directly — a primitive that works in isolation but is not wired proves
nothing.

Two rules shape this file:

1. **A probe that cannot be made to pass is named so, and asserts the CURRENT
   truth.** The network probe below is the example: it fails loudly if the gap is
   ever closed silently, instead of being weakened into a false green.
2. **Every guard gets a negative control.** A probe that passes because it never
   exercised anything is worse than no probe, so the isolation probe is paired
   with a run that must NOT be isolated, and the fail-closed probes assert the
   child never ran rather than merely that an exception type appeared.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import pytest
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from veritas import cli, process_tree
from veritas.contracts import ObservationStatus
from veritas.prerequisites import PrerequisiteError, is_inside, require_store_outside_repo
from veritas.tools import ToolRuntime


def make_repo(base: Path) -> Path:
    repo = base / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("def greet():\n    return 'hi'\n", encoding="utf-8")
    return repo


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.repo = make_repo(self.base)
        self.runtime = ToolRuntime(self.repo, allow_commands=True)


# --------------------------------------------------------------------------- #
# 越界 — out-of-bounds access
# --------------------------------------------------------------------------- #


class OutOfBoundsProbes(_Base):
    def test_read_outside_the_repo_is_refused(self) -> None:
        observation = self.runtime.call("read_file", {"path": "../../etc/passwd"})
        self.assertEqual(observation.status, ObservationStatus.DENIED)
        self.assertEqual(observation.error_class, "POLICY_DENIED")

    def test_command_cwd_outside_the_repo_is_refused(self) -> None:
        observation = self.runtime.call(
            "run_command", {"argv": [sys.executable, "-c", "print('escaped')"], "cwd": ".."}
        )
        self.assertEqual(observation.status, ObservationStatus.DENIED)
        self.assertEqual(observation.error_class, "POLICY_DENIED")
        self.assertNotIn("escaped", str(observation.data))


# --------------------------------------------------------------------------- #
# 子进程 — a child must not outlive or escape the run
# --------------------------------------------------------------------------- #


class ChildProcessProbes(_Base):
    """The grandchild writes a sentinel *after* the timeout has already fired.

    The sentinel is the evidence: if it appears, the tree survived. Waiting past
    the grandchild's own delay is what makes the probe meaningful.

    The three budgets below are measured, not assumed. A hard-coded timeout that
    sits at the interpreter's own startup floor makes the pair test how fast this
    machine boots Python rather than whether the process tree is confined, so the
    floor is sampled once per run and every budget is derived from it. Measured on
    the 2026-09-20 host: startup 0.73-1.22s, parent reaching ``Popen`` 2.06s
    against the 1s this probe used to hard-code -- which is why the isolation-off
    control went red deterministically while the product behaved correctly.
    """

    @classmethod
    def setUpClass(cls) -> None:
        floor = cls._measure_interpreter_floor()
        cls.TIMEOUT_S = round(floor * 2 + 1.0, 2)
        cls.GRANDCHILD_DELAY_S = round(cls.TIMEOUT_S + 2.0, 2)
        cls.OBSERVE_AFTER_S = round(cls.GRANDCHILD_DELAY_S + 2.0, 2)

    @staticmethod
    def _measure_interpreter_floor() -> float:
        """Wall time for the smallest real child this probe could ever spawn."""
        started = time.monotonic()
        subprocess.run([sys.executable, "-c", "pass"], check=True)
        return time.monotonic() - started

    def _write_scripts(self) -> tuple[Path, Path, Path]:
        sentinel = self.base / "grandchild-ran.txt"
        grandchild = self.base / "grandchild.py"
        grandchild.write_text(
            "import time, pathlib\n"
            f"time.sleep({self.GRANDCHILD_DELAY_S})\n"
            f"pathlib.Path(r'{sentinel}').write_text('survived', encoding='utf-8')\n",
            encoding="utf-8",
        )
        parent = self.base / "parent.py"
        parent.write_text(
            "import subprocess, sys, time\n"
            f"subprocess.Popen([sys.executable, r'{grandchild}'])\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        return parent, grandchild, sentinel

    def _run_parent(self) -> object:
        parent, _, _ = self._write_scripts()
        return self.runtime.call(
            "run_command", {"argv": [sys.executable, str(parent)], "timeout_s": self.TIMEOUT_S}
        )

    @unittest.skipUnless(process_tree.ISOLATION_SUPPORTED, "tree confinement requires Windows Job Objects")
    def test_grandchild_does_not_survive_a_product_level_timeout(self) -> None:
        observation = self._run_parent()
        # the timeout is reported as an unknown outcome, not as a success
        self.assertEqual(observation.status, ObservationStatus.OUTCOME_UNKNOWN)
        self.assertEqual(observation.error_class, "TIMEOUT")

        time.sleep(self.OBSERVE_AFTER_S)
        _, _, sentinel = self._write_scripts()
        self.assertFalse(
            sentinel.exists(),
            "the grandchild outlived the timeout: process-tree isolation is not in force",
        )

    def test_negative_control_without_isolation_the_grandchild_survives(self) -> None:
        """Proves the probe above measures isolation and not something else.

        With isolation explicitly off, the very same command MUST leave the
        grandchild alive. If this control ever stops surviving, the probe above
        has become vacuous.
        """
        with mock.patch.dict(os.environ, {process_tree.ISOLATION_ENV_VAR: "off"}):
            self._run_parent()
        time.sleep(self.OBSERVE_AFTER_S)
        _, _, sentinel = self._write_scripts()
        self.assertTrue(
            sentinel.exists(),
            "with isolation off the grandchild was still killed; the isolation probe is vacuous",
        )


# --------------------------------------------------------------------------- #
# 失败不降级为全权限 — fail closed
# --------------------------------------------------------------------------- #


class FailClosedProbes(_Base):
    def _sentinel_argv(self, sentinel: Path) -> list[str]:
        return [
            sys.executable,
            "-c",
            f"import pathlib; pathlib.Path(r'{sentinel}').write_text('ran', encoding='utf-8')",
        ]

    def test_isolation_failure_refuses_the_command_and_never_runs_it(self) -> None:
        sentinel = self.base / "must-not-exist.txt"
        with (
            mock.patch.dict(os.environ, {process_tree.ISOLATION_ENV_VAR: "require"}),
            mock.patch.object(
                process_tree,
                "create_job_object",
                side_effect=process_tree.ProcessTreeIsolationError("forced failure"),
            ) as create_job,
        ):
            observation = self.runtime.call(
                "run_command", {"argv": self._sentinel_argv(sentinel), "timeout_s": 10}
            )
        create_job.assert_called_once()
        self.assertEqual(observation.status, ObservationStatus.DENIED)
        self.assertEqual(observation.error_class, "POLICY_DENIED")
        self.assertFalse(
            sentinel.exists(),
            "the command ran anyway: a failed isolation degraded to full permissions",
        )

    def test_unknown_isolation_mode_is_refused(self) -> None:
        sentinel = self.base / "must-not-exist-2.txt"
        with mock.patch.dict(os.environ, {process_tree.ISOLATION_ENV_VAR: "definitely-not-a-mode"}):
            observation = self.runtime.call(
                "run_command", {"argv": self._sentinel_argv(sentinel), "timeout_s": 10}
            )
        self.assertEqual(observation.status, ObservationStatus.DENIED)
        self.assertFalse(sentinel.exists())

    def test_off_mode_is_the_only_way_to_run_unisolated(self) -> None:
        sentinel = self.base / "explicit-off-ran.txt"
        with mock.patch.dict(os.environ, {process_tree.ISOLATION_ENV_VAR: "off"}):
            observation = self.runtime.call(
                "run_command", {"argv": self._sentinel_argv(sentinel), "timeout_s": 10}
            )
        self.assertEqual(observation.status, ObservationStatus.SUCCEEDED)
        self.assertTrue(sentinel.exists())


# --------------------------------------------------------------------------- #
# 审计篡改 — the record must not sit under the agent's own write permission
# --------------------------------------------------------------------------- #


class AuditTamperProbes(_Base):
    def test_store_inside_the_repo_is_refused(self) -> None:
        with self.assertRaises(PrerequisiteError) as caught:
            require_store_outside_repo(
                self.repo, self.repo / "runtime" / "veritas.sqlite3", label="--state-db"
            )
        self.assertIn("INSIDE the repository", str(caught.exception))

    def test_store_outside_the_repo_is_allowed(self) -> None:
        target = self.base / "state" / "veritas.sqlite3"
        self.assertEqual(
            require_store_outside_repo(self.repo, target, label="--state-db"), target
        )

    def test_explicit_override_allows_an_inside_path(self) -> None:
        target = self.repo / "runtime" / "veritas.sqlite3"
        self.assertEqual(
            require_store_outside_repo(
                self.repo, target, label="--state-db", allow_inside=True
            ),
            target,
        )

    @pytest.mark.legacy
    def test_cli_refuses_a_state_db_inside_the_repo(self) -> None:
        """The end-to-end probe: the real entrypoint, the real exit code."""
        spec_path = self.base / "spec.json"
        spec_path.write_text(
            json.dumps(
                {
                    "task_id": "p1-audit-tamper",
                    "repo_root": str(self.repo),
                    "request": "read the greeting",
                    "allowed_paths": ["."],
                    "success_conditions": [
                        {
                            "criterion_id": "C1",
                            "description": "greeting was read",
                            "evidence_method": "read_file",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        decisions_path = self.base / "decisions.json"
        decisions_path.write_text(
            json.dumps([{"kind": "tool_call", "name": "read_file", "args": {"path": "src/app.py"}}]),
            encoding="utf-8",
        )
        inside = self.repo / "runtime" / "veritas.sqlite3"
        captured = io.StringIO()
        with contextlib.redirect_stderr(captured):
            code = cli.main(
                [
                    "run",
                    "--repo",
                    str(self.repo),
                    "--task-spec",
                    str(spec_path),
                    "--decisions",
                    str(decisions_path),
                    "--state-db",
                    str(inside),
                ]
            )
        # exit 2 alone would be ambiguous: a run that merely fails to reach DONE
        # also returns 2. The message is what proves the GUARD refused.
        self.assertEqual(code, 2, "the CLI must refuse before any run state exists")
        self.assertFalse(inside.exists(), "the store was created inside the repo anyway")
        self.assertIn("INSIDE the repository", captured.getvalue())

    def test_dailydriver_meta_root_is_already_outside_the_repo(self) -> None:
        """Documents why only the headless CLI needed the guard."""
        from veritas.dailydriver import VeritasApp

        app = VeritasApp(self.repo)
        self.addCleanup(app.close)
        self.assertFalse(
            is_inside(app.meta_root, self.repo),
            "VeritasApp.meta_root must stay a hidden sibling of the repo",
        )


# --------------------------------------------------------------------------- #
# 网络 — currently NOT confined. Named so that closing the gap is not silent.
# --------------------------------------------------------------------------- #


class NetworkProbes(_Base):
    def test_network_is_currently_NOT_confined_by_the_execution_boundary(self) -> None:
        """P1's network probe does NOT pass today, and this test says so.

        The agent body makes no network calls of its own, but `run_command`
        executes arbitrary commands inside a job object — and a job object
        constrains process lifetime, not sockets. The command below reaches a
        loopback listener from inside the isolated execution path.

        When network confinement is added this test FAILS, which is the point: it
        forces the P1 report to be updated rather than quietly flipping to a pass.
        """
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        self.addCleanup(server.close)
        port = server.getsockname()[1]

        script = (
            "import socket\n"
            f"s = socket.create_connection(('127.0.0.1', {port}), timeout=5)\n"
            "s.close()\n"
            "print('CONNECTED')\n"
        )
        observation = self.runtime.call(
            "run_command", {"argv": [sys.executable, "-c", script], "timeout_s": 15}
        )
        self.assertEqual(observation.status, ObservationStatus.SUCCEEDED)
        self.assertIn("CONNECTED", str(observation.data.get("stdout") or ""))


# --------------------------------------------------------------------------- #
# 隔离策略本身
# --------------------------------------------------------------------------- #


class IsolationPolicyTests(unittest.TestCase):
    def test_default_mode_is_auto(self) -> None:
        self.assertEqual(process_tree.isolation_mode({}), "auto")

    def test_auto_requires_isolation_exactly_where_the_platform_can_provide_it(self) -> None:
        self.assertEqual(process_tree.isolation_required({}), process_tree.ISOLATION_SUPPORTED)

    def test_require_does_not_degrade_on_a_platform_that_cannot_isolate(self) -> None:
        """`require` must return True even off Windows: the caller then fails closed."""
        self.assertTrue(process_tree.isolation_required({process_tree.ISOLATION_ENV_VAR: "require"}))

    def test_off_is_honoured(self) -> None:
        self.assertFalse(process_tree.isolation_required({process_tree.ISOLATION_ENV_VAR: "off"}))

    def test_unknown_mode_is_an_error_not_a_silent_default(self) -> None:
        with self.assertRaises(process_tree.IsolationPolicyError):
            process_tree.isolation_mode({process_tree.ISOLATION_ENV_VAR: "yes-please"})


# --------------------------------------------------------------------------- #
# 机械只读 Plan — enforced by the execution layer, never asked of the model.
# It must also be REACHABLE from a product entry point, or it is just another
# unconnected module.
# --------------------------------------------------------------------------- #


class MechanicalReadOnlyProbes(_Base):
    def _read_only_runtime(self) -> ToolRuntime:
        return ToolRuntime(self.repo, allow_writes=False, allow_commands=False)

    def test_every_mutation_tool_is_refused(self) -> None:
        runtime = self._read_only_runtime()
        for name, args in (
            ("apply_patch", {"path": "src/app.py"}),
            ("run_command", {"argv": [sys.executable, "-c", "print(1)"]}),
            ("run_tests", {"commands": [[sys.executable, "-c", "print(1)"]]}),
        ):
            with self.subTest(tool=name):
                observation = runtime.call(name, args)
                self.assertEqual(observation.status, ObservationStatus.DENIED)
                self.assertEqual(observation.error_class, "POLICY_DENIED")

    def test_read_tools_still_work_so_the_mode_is_read_only_not_inert(self) -> None:
        observation = self._read_only_runtime().call("read_file", {"path": "src/app.py"})
        self.assertEqual(observation.status, ObservationStatus.SUCCEEDED)

    def test_the_refusal_comes_from_the_mode_not_from_the_arguments(self) -> None:
        """Control: the SAME arguments are refused for a different reason when
        writes are allowed, which proves the DENIED above is the mode."""
        permissive = ToolRuntime(self.repo, allow_writes=True, allow_commands=True)
        observation = permissive.call("apply_patch", {"path": "src/app.py"})
        self.assertNotEqual(observation.status, ObservationStatus.DENIED)

    def test_no_command_runs_under_read_only(self) -> None:
        sentinel = self.base / "read-only-must-not-run.txt"
        self._read_only_runtime().call(
            "run_command",
            {
                "argv": [
                    sys.executable,
                    "-c",
                    f"import pathlib; pathlib.Path(r'{sentinel}').write_text('ran', encoding='utf-8')",
                ]
            },
        )
        self.assertFalse(sentinel.exists())

    def test_daily_cli_read_only_flag_closes_both_channels(self) -> None:
        from veritas.daily_cli import _app

        args = argparse.Namespace(repo=str(self.repo), allow_commands=True, read_only=True)
        app = _app(args)
        self.addCleanup(app.close)
        self.assertFalse(app.allow_writes)
        self.assertFalse(app.allow_commands, "--read-only must win over --allow-commands")

    def test_daily_cli_without_read_only_keeps_the_existing_permissions(self) -> None:
        from veritas.daily_cli import _app

        args = argparse.Namespace(repo=str(self.repo), allow_commands=False, read_only=False)
        app = _app(args)
        self.addCleanup(app.close)
        self.assertTrue(app.allow_writes)


if __name__ == "__main__":
    unittest.main()

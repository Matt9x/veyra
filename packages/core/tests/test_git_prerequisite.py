"""P1-1: the ``git`` executable is a REQUIRED prerequisite of Veritas v1.

Frozen policy (2026-09-15 release hardening)::

    GIT_EXECUTABLE = REQUIRED_EXTERNAL_RUNTIME_PREREQUISITE

Git participates in workspace / user-work safety -- ``git status --porcelain``
supplies the pre-existing-path set the ownership classifier subtracts. A missing
executable must therefore produce an explicit human-readable failure with a
controlled non-zero exit, must NOT surface a raw ``FileNotFoundError`` traceback,
and must NOT let a task start against a fabricated empty ownership baseline.

A workspace that is merely not a git repository is a DIFFERENT case and keeps its
existing semantics.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from veritas import brand
from veritas import prerequisites
from veritas.dailydriver import VeritasApp
from veritas.workspace import git_preexisting_paths


class GitPresentTests(unittest.TestCase):
    """git present => the existing path is unchanged."""

    def test_preexisting_paths_still_come_from_git(self):
        self.assertIsNotNone(prerequisites.git_executable())
        with tempfile.TemporaryDirectory(prefix="veritas-git-present-") as directory:
            root = Path(directory)
            (root / "tracked.py").write_text("x = 1\n", encoding="utf-8")
            subprocess.run(["git", "init", "-q"], cwd=root, check=True, capture_output=True)
            subprocess.run(["git", "add", "tracked.py"], cwd=root, check=True, capture_output=True)
            subprocess.run(
                ["git", "-c", "user.email=veritas@example.invalid", "-c", "user.name=Veritas Test", "commit", "-qm", "base"],
                cwd=root,
                check=True,
                capture_output=True,
            )
            # user work that exists BEFORE the task starts
            (root / "user-work.py").write_text("y = 2\n", encoding="utf-8")
            self.assertEqual(git_preexisting_paths(root), {"user-work.py"})


class GitMissingTests(unittest.TestCase):
    """git executable absent => controlled, explicit, non-degrading failure."""

    def test_missing_git_blocks_the_cli_without_a_traceback(self):
        with tempfile.TemporaryDirectory(prefix="veritas-no-git-") as directory:
            environment = dict(os.environ)
            environment["PATH"] = directory  # nothing named `git` is reachable
            environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
            environment.pop("GIT_DIR", None)
            completed = subprocess.run(
                [sys.executable, "-c", "from veritas.cli import main; raise SystemExit(main(['demo']))"],
                cwd=directory,
                env=environment,
                capture_output=True,
                text=True,
                timeout=300,
            )
        self.assertNotEqual(completed.returncode, 0)
        # The diagnostic's SHAPE is frozen -- one plain-language line, no traceback -- but its
        # product name is read from the display source (ADR-0034 D3). A literal re-typed here
        # would let a rename pass by editing this assertion instead of the surface, which is
        # exactly what Wave 29 caught: this pin still said Veritas after the diagnostic moved.
        self.assertEqual(
            prerequisites.GIT_MISSING_MESSAGE,
            f"Git executable is required for {brand.DISPLAY_ASCII} v1 and was not found on PATH.",
        )
        self.assertEqual(completed.stderr.strip(), f"error: {prerequisites.GIT_MISSING_MESSAGE}")
        self.assertNotIn("Traceback", completed.stderr)
        self.assertNotIn("FileNotFoundError", completed.stderr)
        # no task output at all: the run never started
        self.assertEqual(completed.stdout, "")

    def test_missing_git_never_fabricates_an_ownership_baseline(self):
        with tempfile.TemporaryDirectory(prefix="veritas-no-git-baseline-") as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            (root / "README.md").write_text("Veritas\n", encoding="utf-8")
            meta_root = Path(directory) / "meta"
            app = VeritasApp(root, meta_root=meta_root)
            with mock.patch.object(prerequisites, "git_executable", return_value=None):
                # the ownership lookup must REFUSE, not answer "nothing was modified"
                with self.assertRaises(prerequisites.GitExecutableMissing):
                    git_preexisting_paths(root)
                # and the product must refuse to start the task at all
                with self.assertRaises(prerequisites.GitExecutableMissing):
                    app.run_task("read README.md")
            self.assertEqual([entry.name for entry in meta_root.iterdir()], [])


class NonGitWorkspaceTests(unittest.TestCase):
    """A directory that is not a git repository keeps its existing semantics."""

    def test_plain_directory_still_yields_an_empty_preexisting_set(self):
        with tempfile.TemporaryDirectory(prefix="veritas-non-git-") as directory:
            root = Path(directory)
            (root / "README.md").write_text("Veritas\n", encoding="utf-8")
            self.assertEqual(git_preexisting_paths(root), set())


if __name__ == "__main__":
    unittest.main()

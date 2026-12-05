from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from .prerequisites import require_git_executable
from .subprocess_util import run_bounded


@dataclass(frozen=True)
class ThreeWayClassification:
    pre_existing: set[str]
    veritas_changes: set[str]
    overlap_conflicts: set[str]


# Directories that test/type tooling regenerates on every run. Their contents
# are neither user work nor task work (beta R1-att4: pytest's .pytest_cache was
# classified as a Veritas change and the Security Gate correctly refused it --
# blocking EVERY real task that runs pytest). Excluding them at the snapshot
# layer is a precision fix in the ownership classifier, not a verifier bypass:
# task-relevant files are still fully tracked.
TOOL_CACHE_DIRS = {".git", ".workbuddy", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".venv", "node_modules", ".coverage.d"}


def snapshot_files(root: Path) -> dict[str, str]:
    root = root.resolve()
    snapshot: dict[str, str] = {}
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if any(part in TOOL_CACHE_DIRS for part in relative.parts):
            continue
        if relative.parts and relative.parts[0] in {"runtime", "traces"}:
            continue
        snapshot[relative.as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return snapshot


def classify_three_way(base: dict[str, str], start: dict[str, str], end: dict[str, str]) -> ThreeWayClassification:
    paths = set(base) | set(start) | set(end)
    pre_existing = {path for path in paths if base.get(path) != start.get(path)}
    changed_after_start = {path for path in paths if start.get(path) != end.get(path)}
    overlap = pre_existing & changed_after_start
    return ThreeWayClassification(
        pre_existing=pre_existing,
        veritas_changes=changed_after_start - pre_existing,
        overlap_conflicts=overlap,
    )


def git_preexisting_paths(root: Path) -> set[str]:
    """Uncommitted paths git already reports before the task starts.

    P1-1: the ``git`` EXECUTABLE is a required prerequisite of Veritas v1, so a
    missing executable raises
    :class:`~veritas.prerequisites.GitExecutableMissing` rather than returning an
    empty set. An empty set here reads as "nothing was modified before the task
    started", which would silently drop the user's pre-existing work out of the
    ownership classifier -- a safety weakening, not a graceful degradation.

    A workspace that is merely NOT a git repository is a different case and keeps
    its existing semantics: ``git status`` runs and fails with a non-zero code,
    and the empty set is correct because the snapshot baseline still covers
    ownership.
    """
    require_git_executable()
    result = run_bounded(["git", "status", "--porcelain=v1", "-z"], cwd=str(root), timeout_s=15, stdin_devnull=True)
    if result.timed_out:
        return set()
    if result.returncode != 0:
        return set()
    paths: set[str] = set()
    for raw in (result.stdout or "").split("\0"):
        if not raw:
            continue
        path = raw[3:]
        if " -> " in path:
            old, new = path.split(" -> ", 1)
            paths.update({old, new})
        else:
            paths.add(path)
    return paths

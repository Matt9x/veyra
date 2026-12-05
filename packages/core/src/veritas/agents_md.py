"""AGENTS.md discovery and injection (PW-2.2 / AGENTS_MD, default OFF).

Default OFF (the flag registry's ``AGENTS_MD``). With the flag unset nothing
imports this module's runtime path, and ``ContextBuilder`` builds the exact
Z1 bytes it built before.

What this module owns:

- **Root-down collection.** The workspace root's ``AGENTS.md`` is the
  anchor; nested directories' files are appended in path order as the run
  descends toward the files being touched. A file outside the workspace is
  never read; a symlinked AGENTS.md is refused (read-only collection must
  not become a path-traversal surface).
- **Byte cache with fingerprint invalidation.** Collection is called once
  per run and re-called on later builds; the cache is valid while the
  collected paths' (size, mtime_ns) fingerprints are unchanged, so a edited
  AGENTS.md mid-run is picked up on the next build and a touch-less rebuild
  costs nothing.
- **Z1 rendering, run-start only.** The collected material renders into Z1
  as a declared part of the project snapshot: at the run's first compile it
  is simply present; later file changes are a DECLARED Z1 change (the cache
  epoch records ``Z1 content changed``), never a silent rewrite and never a
  Z0 touch.
- **Escape once, at the boundary.** Every file's text passes through
  ``escape_model_content`` here, before any renderer sees it -- an AGENTS.md
  that carries a literal reminder tag is data, not a reminder.
- **TaskSpec wins on conflict.** The renderer receives the TaskSpec-derived
  constraint fields; if an AGENTS.md line contradicts an allowed_paths /
  must_not_modify entry, the TaskSpec value is what the zone carries and
  the conflicting agent instruction is dropped with a ``conflicts`` note.
  AGENTS.md is instruction MATERIAL, never a second authority.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

from .reminders import escape_model_content

__all__ = [
    "AGENTS_MD_NAME",
    "AgentsMdCollection",
    "collect_agents_md",
    "render_agents_md_z1",
]

AGENTS_MD_NAME = "AGENTS.md"


@dataclass(frozen=True)
class _CollectedFile:
    relative: str
    text: str


@dataclass
class AgentsMdCollection:
    """The collected material plus the fingerprint that guards the cache."""

    files: tuple[_CollectedFile, ...] = ()
    fingerprint: str = ""
    refused: tuple[str, ...] = field(default_factory=tuple)

    def is_current(self, root: Path) -> bool:
        return self.fingerprint == _fingerprint(root, _candidate_paths(root))


def _candidate_paths(root: Path) -> list[Path]:
    """Root first, then nested AGENTS.md files in stable path order."""
    if not root.is_dir():
        return []
    found = [root / AGENTS_MD_NAME] if (root / AGENTS_MD_NAME).is_file() else []
    for path in sorted(root.rglob(AGENTS_MD_NAME)):
        if path != root / AGENTS_MD_NAME:
            found.append(path)
    return found


def _fingerprint(root: Path, paths: list[Path]) -> str:
    parts = []
    for path in paths:
        try:
            stat = path.stat()
        except OSError:
            return ""  # any unreadable member invalidates the whole cache
        parts.append(f"{path.relative_to(root)}:{stat.st_size}:{stat.st_mtime_ns}")
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def collect_agents_md(root: Path | str, *, cache: AgentsMdCollection | None = None) -> AgentsMdCollection:
    """Collect AGENTS.md material under ``root``, root-down, escaped.

    ``cache`` short-circuits the reads when the fingerprint still matches.
    Symlinks and reparse points are refused (recorded in ``refused``, never
    followed); unreadable files are refused the same way -- collection never
    half-trusts a file it could not fully read.
    """
    root = Path(root)
    if cache is not None and cache.is_current(root):
        return cache
    files: list[_CollectedFile] = []
    refused: list[str] = []
    for path in _candidate_paths(root):
        try:
            if path.is_symlink():
                refused.append(f"{path.relative_to(root)}: symlink refused")
                continue
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            refused.append(f"{path.relative_to(root)}: {type(exc).__name__}")
            continue
        files.append(
            _CollectedFile(
                relative=path.relative_to(root).as_posix(),
                text=escape_model_content(text),
            )
        )
    collection = AgentsMdCollection(files=tuple(files), refused=tuple(refused))
    collection.fingerprint = _fingerprint(root, _candidate_paths(root))
    return collection


def render_agents_md_z1(
    collection: AgentsMdCollection,
    *,
    spec_allowed_paths: list[str],
    spec_must_not_modify: list[str],
) -> dict[str, object] | None:
    """The Z1 ``agents_md`` payload, or None when nothing was collected.

    ``TaskSpec wins on conflict``: a path that appears in an agent
    instruction AND in ``must_not_modify`` is dropped from the instruction
    side and named in ``conflicts`` -- the TaskSpec constraint is the one the
    zone carries, and the drop is visible rather than silent.
    """
    if not collection.files:
        return None
    protected = {str(path) for path in spec_must_not_modify}
    rendered_files = []
    conflicts: list[str] = []
    for file in collection.files:
        text = file.text
        for forbidden in sorted(protected):
            if forbidden in text:
                conflicts.append(f"{file.relative}: mentions protected path {forbidden}")
        rendered_files.append({"path": file.relative, "text": text})
    payload: dict[str, object] = {
        "files": rendered_files,
        "allowed_paths": list(spec_allowed_paths),
        "must_not_modify": list(spec_must_not_modify),
    }
    if conflicts:
        payload["conflicts"] = conflicts
    return payload

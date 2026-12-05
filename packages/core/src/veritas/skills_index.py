"""Progressive skill disclosure: an index in context, bodies on demand (PW-4.5).

Default OFF (the flag registry's ``AGENTS_MD``-style gating is not used here;
this rides the existing ``skill`` tool, which is already ADR-0051 gated). The
builder only renders an index when the runner hands it one.

The disclosure rule:

- **Context carries the INDEX only** -- skill id plus a short, machine-derived
  description (the first non-empty line, capped). The body never enters the
  context automatically.
- **The body is fetched through the existing ``skill`` tool** (ADR-0051):
  operator-enabled, NON_AUTHORITATIVE by type, never authoritative. Nothing
  here adds a fetch path, an enable path, or a second registry read.
- **The index is instruction material, never authority.** It states what
  exists; it cannot enable anything, and a skill absent from the operator's
  registry is absent from the index.
- **Deterministic.** Sorted by skill id; the description is a pure function of
  the file's first line, so the same tree yields the same index bytes.
"""
from __future__ import annotations

from collections.abc import Iterable

from .reminders import escape_model_content

__all__ = [
    "MAX_INDEX_DESCRIPTION_CHARS",
    "build_skills_index",
]

#: One index line's description budget: enough to choose a skill, not enough
#: to smuggle a body into the cached prefix.
MAX_INDEX_DESCRIPTION_CHARS = 160


def _description(content: str) -> str:
    """The first non-empty line, stripped of markdown heading marks, capped."""
    for line in content.splitlines():
        cleaned = line.strip().lstrip("#").strip()
        if cleaned:
            return cleaned[:MAX_INDEX_DESCRIPTION_CHARS]
    return ""


def build_skills_index(discovered: Iterable[object]) -> list[dict[str, str]]:
    """The context-visible index: ``[{"skill_id", "description"}]``.

    ``discovered`` items carry ``skill_id`` and ``content`` (the discovery
    shape). Every string is escaped before it can reach the model; the body
    is never included.
    """
    entries: list[dict[str, str]] = []
    for item in discovered:
        skill_id = str(getattr(item, "skill_id", "") or "")
        if not skill_id:
            continue
        description = _description(str(getattr(item, "content", "") or ""))
        entries.append(
            {
                "skill_id": escape_model_content(skill_id),
                "description": escape_model_content(description),
            }
        )
    entries.sort(key=lambda entry: entry["skill_id"])
    return entries

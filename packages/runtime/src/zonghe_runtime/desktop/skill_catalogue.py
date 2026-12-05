"""UPG5 -- the skills surface: discovery facts a UI or CLI can render.

The discovery module scans a tree; this one is the production caller and the presentation
boundary. A catalogue nobody builds answers nothing, so the facade calls this at start(); and a
UI needs FACTS, not objects, so the conversion happens here rather than in every caller.

**available is explicit.** A catalogue that could not be built (an unreadable workspace, a
permission error) must not render as an empty list, because 'we could not look' and 'there are
none' are different facts -- section 7.1 forbids collapsing them. So the facts carry the flag,
and the facade records the reason.
"""

from __future__ import annotations

from pathlib import Path

from ..runtime.skill_discovery import discover_skills


def workspace_skill_facts(workspace_root) -> dict:
    """Discover one workspace's skills and return renderable facts.

    Raises on an unreadable workspace, which the facade records: the alternative is an empty
    list that reads as "no skills", which is the blank-success shape section 18 refuses.
    """
    catalogue = discover_skills(Path(workspace_root))
    return {
        "available": True,
        "count": len(catalogue.skills),
        "names": list(catalogue.names()),
        "summaries": catalogue.summaries(),
        "refused": [dict(r) for r in catalogue.refused],
        "scanned_roots": list(catalogue.scanned_roots),
    }


def empty_skill_facts(reason: str = "") -> dict:
    """The facts for a workspace that could not be scanned. Names WHY, never just empty."""
    return {
        "available": False,
        "reason": str(reason),
        "count": 0,
        "names": [],
        "summaries": [],
        "refused": [],
        "scanned_roots": [],
    }

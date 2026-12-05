"""Frozen v0.1 capability vocabulary (DECISIONS.md D05).

Exactly eleven flat terms. No additions, no hierarchy, no aliases, no fuzzy
matching, and no inference from ``tool_id`` / ``canonical_name`` / ``description``
/ ``schema`` / executable name. Membership comes only from explicit
``CapabilityBinding`` records whose origin is ``ADAPTER_DEFAULT`` or
``OPERATOR_MAP``.

This module is the single executable source of truth for the vocabulary
(``CAPABILITY_VOCABULARY_DEFINITION_COUNT == 1``).
"""

from __future__ import annotations

#: The frozen eleven-term vocabulary, in DECISIONS.md D05 order.
CAPABILITY_VOCABULARY: tuple[str, ...] = (
    "fs.read",
    "fs.write",
    "git.inspect",
    "git.modify",
    "shell.execute",
    "python.execute",
    "node.execute",
    "browser.navigate",
    "search.web",
    "net.http",
    "mcp.tool_invoke",
)

#: Exact-match membership set.
KNOWN_CAPABILITIES: frozenset[str] = frozenset(CAPABILITY_VOCABULARY)


def is_known_capability(name: object) -> bool:
    """Exact-match membership test.

    No case folding, no aliasing, no fuzzy matching, no substring matching.
    """

    return isinstance(name, str) and name in KNOWN_CAPABILITIES


def canonical_capability(name: object) -> str | None:
    """Return the frozen term for an exact match, else ``None``.

    Deliberately performs no normalization of any kind: a near-miss such as
    ``"FS.READ"``, ``"fs.read "``, or ``"fs.read_file"`` is *unknown*, never an
    alias. Callers must not treat a ``None`` result as a hint to guess.
    """

    if isinstance(name, str) and name in KNOWN_CAPABILITIES:
        return name
    return None


__all__ = [
    "CAPABILITY_VOCABULARY",
    "KNOWN_CAPABILITIES",
    "canonical_capability",
    "is_known_capability",
]

"""WP18 (OPT20): the Runtime half of the unified parallel resource semantics.

The decision function here is MIRRORED VERBATIM from Core's
``veritas.parallel_gate`` (``normalize_scope_entry`` + the disjointness
predicate + the conservative empty-scope rule). The mirroring is deliberate
and test-enforced: the two stacks must answer the SAME inputs with the SAME
decision. What this module adds is the Runtime-side derivation:

    actual resolved paths  ->  scope entries  ->  parallel-safe decision

The derivation covers the pure-read tool family only; an unknown effect
class, a missing path argument, or a tool the trusted tables do not grade
pure-read yields "serial" -- resource identity is never guessed from a model
string, and an unnameable resource never joins a parallel batch. This module
does NOT enable parallelism anywhere (WP19 owns the dispatcher, default-off).
"""

from __future__ import annotations

from typing import Any

#: The pure-read tools whose scope can be derived from the actual arguments.
#: Mirrors Core's PARALLEL_READ_ONLY_TOOLS.
PARALLEL_READ_ONLY_TOOLS = frozenset(
    {"list_files", "read_file", "search", "list_tree", "git_status", "git_diff"}
)


def normalize_scope_entry(entry: str) -> str:
    """MIRROR of Core's normalize_scope_entry -- keep the two byte-identical.

    Windows semantics: case-insensitive, both separators are the same
    separator, ``.`` segments vanish, ``..`` collapses against the previous
    segment, and a trailing separator is removed.
    """
    text = str(entry).replace("\\", "/").strip().lower()
    segments: list[str] = []
    for segment in text.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if segments and segments[-1] != "..":
                segments.pop()
            else:
                segments.append("..")
            continue
        segments.append(segment)
    return "/".join(segments)


def scopes_conflict(left: set[str], right: set[str]) -> bool:
    """Whether two normalized scope sets name a shared resource.

    Pairwise prefix logic on normalized entries, mirroring Core's
    ``_scopes_disjoint`` inner comparison.
    """
    for entry_left in left:
        norm_left = normalize_scope_entry(entry_left)
        for entry_right in right:
            norm_right = normalize_scope_entry(entry_right)
            if entry_right.startswith(entry_left) or entry_left.startswith(entry_right):
                return True
            if norm_right.startswith(norm_left) or norm_left.startswith(norm_right):
                return True
    return False


def batch_parallel_safe(scopes: list[set[str]], *, tool_ids: list[str]) -> bool:
    """The batch decision, mirroring Core's ``parallel_gate`` admission.

    Every tool must be a pure read; every scope must be non-empty; all scopes
    must be pairwise disjoint. The same inputs give the same decision as the
    Core gate (cross-stack property test enforced).
    """
    if len(scopes) < 2 or len(tool_ids) != len(scopes):
        return False
    for tool_id in tool_ids:
        if tool_id not in PARALLEL_READ_ONLY_TOOLS:
            return False
    if any(not scope for scope in scopes):
        return False
    for i in range(len(scopes)):
        for j in range(i + 1, len(scopes)):
            if scopes_conflict(scopes[i], scopes[j]):
                return False
    return True


def derive_resource_scope(tool_id: str, args: dict[str, Any] | None) -> set[str]:
    """Derive one call's scope from the ACTUAL resolved arguments.

    Unknown tool, unknown effect, or a missing path argument yields an EMPTY
    scope -- and an empty scope is conservative-serial by contract.
    """
    args = args or {}
    if tool_id not in PARALLEL_READ_ONLY_TOOLS:
        return set()
    if tool_id in ("git_status", "git_diff"):
        # The repository metadata the reads touch, from the trusted derivation
        # (not from a model-provided string).
        return {".git"}
    path = args.get("path")
    if not isinstance(path, str) or not path:
        return set()
    if tool_id == "read_file":
        return {path}
    # list_files / list_tree / search read under the rooted directory.
    entry = path if path in (".", "") else path.rstrip("/\\") + "/"
    return {entry}

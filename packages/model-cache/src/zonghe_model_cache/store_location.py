"""R1-Q2 -- store location qualification policy.

A narrow safety precondition, not a product-location decision. It answers one question: **is this
candidate store path outside every root the cache must not write into?** The roots are the Runtime
repository, the Core repository, and the model-facing workspace under test.

Deliberately NOT here: a global product path, a `~/.zonghe` decision, a `~/.veritas` migration, a Desktop
preference, or Runtime configuration. Those belong to later deployment work. This module only refuses
dangerous locations; it never chooses one.

## Why this is NOT the MC1 namespace rule

MC1 workspace namespace is **lexical** path identity, and it must NOT resolve links -- resolving would
collapse a logical path onto its target and merge two distinct workspaces (the defect MC0-F-R2 repaired).

This check has the opposite requirement. It is a **security containment** question: a path resolving
*inside* a forbidden root must be rejected **even when supplied through an alias**. So it deliberately uses
`Path.resolve()`, which follows links, junctions and reparse points and normalizes case for existing
components. Reusing the MC1 lexical rule here would be a vulnerability: a junction into the Runtime repo
would pass a lexical check while writing inside the Runtime.

The two rules look contradictory only if identity is conflated with containment. They are different
questions and correctly have different answers.

## Fail-closed posture

Every failure mode refuses: a relative path, a path that cannot be resolved, and a forbidden root that
cannot be resolved. Where the host cannot prove containment, the check refuses rather than assuming safety.
"""

from __future__ import annotations

import os
from pathlib import Path

from .store_errors import StoreLocationRefused

__all__ = ["validate_store_location", "location_allows", "QUALIFICATION_FORBIDDEN_ROOTS"]

#: The root set that qualification must always refuse, independent of caller-supplied roots.
QUALIFICATION_FORBIDDEN_ROOTS = ("runtime_repository", "core_repository", "task_workspace")


def _resolve(candidate: os.PathLike[str] | str, *, label: str) -> Path:
    """Resolve to a canonical absolute path, or refuse.

    `resolve()` is used **on purpose** (see the module docstring): containment must survive aliases, which
    a lexical comparison would not. `strict=False` is the default, so a not-yet-existing store file still
    resolves -- the store is normally created after the check.
    """
    try:
        path = Path(candidate)
    except (TypeError, ValueError) as exc:
        raise StoreLocationRefused(
            f"{label} is not a usable path", detail=type(exc).__name__
        ) from exc

    if not str(path):
        raise StoreLocationRefused(f"{label} is empty")

    # A relative candidate is refused outright rather than silently resolved against the CWD. Silently
    # anchoring it would make the check depend on where the process happened to start -- exactly the
    # ambient state a security check must not rely on.
    if not path.is_absolute():
        raise StoreLocationRefused(
            f"{label} must be an absolute path; a relative path is refused rather than anchored to the "
            "process working directory",
            detail=f"candidate={path.name}",
        )

    try:
        return path.resolve()
    except (OSError, RuntimeError) as exc:
        raise StoreLocationRefused(
            f"{label} could not be resolved; refusing rather than assuming it is safe",
            detail=type(exc).__name__,
        ) from exc


def location_allows(candidate: os.PathLike[str] | str, forbidden_roots) -> tuple[bool, str]:
    """Return `(allowed, reason)` without raising, for controls that must report both directions."""
    try:
        validate_store_location(candidate, forbidden_roots)
        return True, ""
    except StoreLocationRefused as exc:
        return False, exc.message


def validate_store_location(candidate: os.PathLike[str] | str, forbidden_roots) -> Path:
    """Refuse `candidate` if it resolves inside any forbidden root. Returns the resolved path.

    `candidate` is a store directory or database file. Every forbidden root is resolved the same way, so an
    alias spelling of a root is caught as well as an alias spelling of the candidate.
    """
    resolved = _resolve(candidate, label="store location")

    for root in forbidden_roots:
        resolved_root = _resolve(root, label="forbidden root")
        # Containment is tested on RESOLVED paths, so separators, `..`, case and link aliases have already
        # collapsed. `is_relative_to` is an exact component-wise check, so a sibling directory sharing a
        # name prefix (for example `runtime-backup` against `runtime`) is correctly NOT contained.
        if resolved == resolved_root or resolved.is_relative_to(resolved_root):
            raise StoreLocationRefused(
                "store location resolves inside a forbidden root; the cache database must not live in the "
                "Runtime repository, the Core repository, or the workspace under test",
                detail=f"forbidden_root={resolved_root.name}",
            )

    return resolved

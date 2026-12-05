"""DD3 — the declared write targets of one tool call, extracted BEFORE it runs.

Core's runner has the same function (`runner.py::_write_targets`) and the same rule: the paths a
**mutating** call will touch are named from the arguments before the effect, because that is what
makes the journal's before-snapshot a snapshot rather than a post-hoc reconstruction.

**Declaration, not inference.** The mapping is per tool id and total over the DD1 catalogue: the
three read tools declare no targets (a read is not an edit and leaves no journal record), the
whole-content write names its one path, and the allow-listed command adapter declares none — a
command's effects are probe-reconciled (`RECONCILE_BY_PROBE`), not hash-reconciled, and claiming
journal protection for effects nobody can name would be the false comfort this module exists to
refuse. An unknown tool id declares nothing: an unregistered tool is refused at dispatch anyway.

This module is the **DD3 surface** of that mapping. Core's own `_write_targets` reads Core's
`changes` argument spelling (its runner's patch shape); the Runtime's `apply_patch` adapter
takes a single `path`, so the declaration below reads the catalogue's actual argument contract.
The two agree where the adapters agree, and the differential control pins the journal semantics —
not this thin path extraction — against Core.
"""

from __future__ import annotations

from typing import Any

#: The DD1 catalogue's mutating tools and the argument that names their target.
#: Total over the catalogue; a tool not named here declares no targets.
_WRITE_TARGET_ARGS: dict[str, str] = {
    "apply_patch": "path",
    "delete_path": "path",
    "move_path": "path",
}


def write_targets(tool_id: str, args: dict[str, Any]) -> list[str]:
    """The workspace-relative paths this call would write, before it runs. Never raises."""
    arg_name = _WRITE_TARGET_ARGS.get(tool_id)
    if arg_name is None or not isinstance(args, dict):
        return []
    value = args.get(arg_name)
    if not isinstance(value, str) or not value:
        return []
    if tool_id=="move_path":
        destination=args.get("new_path")
        if isinstance(destination,str) and destination:
            return list(dict.fromkeys((value,destination)))
    return [value]

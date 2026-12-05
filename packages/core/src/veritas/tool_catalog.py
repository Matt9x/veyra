"""WP10 (OPT12): the single trusted tool catalog and its parameter declarations.

What this module owns, so the surfaces cannot drift apart:

- **One parameter table.** ``TOOL_PARAMETERS`` is the trusted declaration of
  every model-visible tool's arguments: names, types, requiredness, and the
  honest description a model needs to form a call. It is the machine-readable
  form of the prose contract in ``provider.py``; a new tool needs a policy row
  (``tools.TOOL_POLICY``), a definition (``ToolRuntime._definitions``) AND a
  parameter row here, and the consistency guards below refuse an incomplete
  set at import time.

- **Derived, deterministic surfaces.** ``catalog()`` and
  ``parameter_schema()`` are derived from the trusted tables in sorted, stable
  order; nothing here is hand-maintained per consumer. ``catalog_fingerprint()``
  is the hash a request header can pin.

- **Visibility filtering happens BEFORE any presentation.** ``catalog()``
  takes the runtime's enabled set and returns ONLY those tools: a disabled
  tool is structurally absent from what the model can discover, and search or
  ranking never sees it (discovery is not enablement, §6.3).

- **This module is a leaf.** It imports the trusted tables and nothing that
  imports it, so adding a consumer cannot create a cycle.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from .tools import TOOL_POLICY, ToolRuntime

__all__ = [
    "ParamSpec",
    "TOOL_PARAMETERS",
    "catalog",
    "catalog_fingerprint",
    "parameter_schema",
]


@dataclass(frozen=True)
class ParamSpec:
    """One declared parameter. Types are the neutral JSON vocabulary."""

    name: str
    type: str  # "string" | "integer" | "boolean" | "array" | "object"
    required: bool = False
    description: str = ""

    _TYPES = ("string", "integer", "boolean", "array", "object")


#: THE trusted parameter declarations. Sorted by tool name; every entry must
#: have a TOOL_POLICY row and a ToolRuntime definition (guarded below).
TOOL_PARAMETERS: dict[str, tuple[ParamSpec, ...]] = {
    "apply_patch": (
        ParamSpec("changes", "array", True,
            "One physical source line per list item; never carry the 'N: ' display prefix back."),
    ),
    "delegate_subagent": (
        ParamSpec("brief", "object", True,
            "The DelegationFact brief. The bridge owns the child provider and budget slice."),
    ),
    "delete_path": (
        ParamSpec("path", "string", True, "Workspace-relative path to remove."),
        ParamSpec("recursive", "boolean", False,
            "Required true for a directory. A directory delete without it is refused."),
    ),
    "git_diff": (),
    "git_status": (),
    "job_kill": (
        ParamSpec("job_id", "string", True, "The job registry id to kill."),
    ),
    "job_list": (),
    "job_output": (
        ParamSpec("job_id", "string", True, "The job registry id to read."),
        ParamSpec("tail_bytes", "integer", False, "Read only the last N bytes."),
    ),
    "job_start": (
        ParamSpec("argv", "array", True, "The command vector to start in the background."),
        ParamSpec("cwd", "string", False, "Workspace-relative working directory (default '.')."),
    ),
    "list_files": (
        ParamSpec("path", "string", False, "Workspace-relative directory (default '.')."),
        ParamSpec("max_depth", "integer", False, "Maximum recursion depth."),
        ParamSpec("max_entries", "integer", False, "Maximum entries returned."),
    ),
    "list_tree": (
        ParamSpec("path", "string", False, "Workspace-relative directory (default '.')."),
        ParamSpec("max_depth", "integer", False, "Maximum recursion depth."),
        ParamSpec("max_dirs", "integer", False, "Maximum directories returned."),
    ),
    "move_path": (
        ParamSpec("path", "string", True, "Workspace-relative source path."),
        ParamSpec("new_path", "string", True, "Workspace-relative destination path."),
    ),
    "read_file": (
        ParamSpec("path", "string", True, "Workspace-relative file path."),
        ParamSpec("start_line", "integer", False, "1-based first line (default 1)."),
        ParamSpec("max_lines", "integer", False, "Maximum lines to display."),
        ParamSpec("end_line", "integer", False, "1-based last line."),
    ),
    "run_code": (
        ParamSpec("code", "string", True, "Model-written Python executed in an isolated subprocess."),
        ParamSpec("timeout_s", "integer", False, "Cooperative ceiling, capped by the runtime maximum."),
    ),
    "run_command": (
        ParamSpec("argv", "array", True, "The command vector; no shell interpretation."),
        ParamSpec("cwd", "string", False, "Workspace-relative working directory (default '.')."),
        ParamSpec("timeout_s", "integer", False, "Cooperative ceiling, capped by the runtime maximum."),
    ),
    "run_tests": (
        ParamSpec("commands", "array", True,
            'List of argv vectors, e.g. [["python","-m","unittest","-q"]].'),
        ParamSpec("cwd", "string", False, "Workspace-relative working directory (default '.')."),
        ParamSpec("timeout_s", "integer", False, "Per-command cooperative ceiling."),
    ),
    "search": (
        ParamSpec("query", "string", True, "The text to search for."),
        ParamSpec("path", "string", False, "Workspace-relative root (default '.')."),
        ParamSpec("mode", "string", False, "'literal' (default) or 'regex'."),
        ParamSpec("max_matches", "integer", False, "Maximum matches returned."),
    ),
    "skill": (
        ParamSpec("skill_id", "string", True, "The trusted skill id to read material from."),
        ParamSpec("list", "boolean", False, "List available trusted skills instead of reading one."),
    ),
    "web_fetch": (
        ParamSpec("url", "string", True, "The absolute URL to fetch (network capability required)."),
    ),
    "web_search": (
        ParamSpec("query", "string", True, "The query (network capability required)."),
    ),
}

# -- import-time consistency guards: an incomplete trusted set is a defect the
# process must refuse to start with, not a row a consumer discovers at call time.
_DECLARED_TOOLS = frozenset(definition.name for definition in ToolRuntime._definitions)
_POLICY_TOOLS = frozenset(TOOL_POLICY)

if TOOL_PARAMETERS.keys() - _DECLARED_TOOLS:
    raise RuntimeError(
        "TOOL_PARAMETERS names a tool ToolRuntime does not define: "
        f"{sorted(TOOL_PARAMETERS.keys() - _DECLARED_TOOLS)}"
    )
if _DECLARED_TOOLS - TOOL_PARAMETERS.keys():
    raise RuntimeError(
        "ToolRuntime defines a tool with no TOOL_PARAMETERS row: "
        f"{sorted(_DECLARED_TOOLS - TOOL_PARAMETERS.keys())}"
    )
if TOOL_PARAMETERS.keys() != _POLICY_TOOLS:
    raise RuntimeError(
        "TOOL_PARAMETERS and TOOL_POLICY disagree: "
        f"params-only={sorted(TOOL_PARAMETERS.keys() - _POLICY_TOOLS)} "
        f"policy-only={sorted(_POLICY_TOOLS - TOOL_PARAMETERS.keys())}"
    )
for _name, _specs in TOOL_PARAMETERS.items():
    for _spec in _specs:
        if _spec.type not in ParamSpec._TYPES:
            raise RuntimeError(f"{_name}.{_spec.name}: unknown parameter type {_spec.type!r}")
    _spec_names = [spec.name for spec in _specs]
    if len(_spec_names) != len(set(_spec_names)):
        raise RuntimeError(f"{_name}: duplicate parameter name in {_spec_names}")


def catalog(*, enabled: frozenset[str] | set[str] | None = None) -> list[dict]:
    """The deterministic catalog of model-visible tools.

    ``enabled=None`` means "every declared tool" (the v1 default). When a
    runtime passes its enabled set, DISABLED TOOLS ARE ABSENT -- the filter
    runs here, before any consumer ranks, truncates, or renders, so a hidden
    tool cannot be rediscovered through a detail lookup.
    """
    entries = []
    for name in sorted(TOOL_PARAMETERS):
        if enabled is not None and name not in enabled:
            continue
        policy = TOOL_POLICY[name]
        entries.append(
            {
                "name": name,
                "capability": policy.capability.value,
                "risk_level": policy.risk_level,
                "needs_approval": policy.needs_approval,
                "parameters": [
                    {"name": spec.name, "type": spec.type, "required": spec.required}
                    for spec in TOOL_PARAMETERS[name]
                ],
            }
        )
    return entries


def parameter_schema(tool: str) -> dict | None:
    """The JSON-schema-shaped detail for ONE tool, or None when unknown.

    Serves the on-demand lookup: the model asks for a tool's parameters by
    name and gets the same trusted declaration the catalog summarized.
    """
    name = ToolRuntime._aliases.get(str(tool), str(tool))
    specs = TOOL_PARAMETERS.get(name)
    if specs is None:
        return None
    return {
        "name": name,
        "type": "object",
        "properties": {
            spec.name: {"type": spec.type, "description": spec.description} for spec in specs
        },
        "required": [spec.name for spec in specs if spec.required],
        "additionalProperties": False,
    }


def catalog_fingerprint() -> str:
    """A stable hash over the full trusted declaration set."""
    payload = json.dumps(catalog(), sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]

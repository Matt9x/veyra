"""Deferred tool details and schema shrink-to-summary (PW-4.2 / TOOL_SEARCH).

Default OFF (the flag registry's ``TOOL_SEARCH``). With the flag unset the
catalog the model sees is exactly today's: full entries, full schemas.

What this module owns when the flag is on:

- **Deferred detail.** A catalog entry may be marked ``deferred`` when its
  full parameter schema is large enough that carrying it in every request
  costs more than asking for it on demand. A deferred entry still names the
  tool (name + capability + risk) -- the model can see it exists and must
  look it up before calling it. Nothing is hidden: a deferred tool is
  discoverable, and the lookup returns the same trusted declaration.
- **The >5KB rule.** The threshold is a CONSTANT, not a per-tool judgement:
  a schema whose rendered JSON exceeds ``DEFER_THRESHOLD_BYTES`` is deferred
  and shrunk to a summary plus a ``tool_info`` pointer. Below the threshold
  the entry is untouched, so a small tool's wire bytes never move.
- **Shrink is honest.** The summary states the parameter COUNT and that the
  full declaration is retrievable; it never silently drops parameters in a
  way the model could mistake for the whole contract.

Why this is not a permission surface: visibility filtering happens in
``tool_catalog.catalog()`` BEFORE this module runs, so a disabled tool is
already absent and can never be "found" by a lookup (discovery is not
enablement).
"""
from __future__ import annotations

import json

from .tool_catalog import TOOL_PARAMETERS, catalog, parameter_schema

__all__ = [
    "DEFER_THRESHOLD_BYTES",
    "TOOL_INFO_NAME",
    "catalog_with_details",
    "tool_info_payload",
]

#: A rendered parameter schema larger than this is deferred. Mirrors the
#: plan's ">5KB schema" clause as a single constant.
DEFER_THRESHOLD_BYTES = 5 * 1024

#: The on-demand lookup tool's name.
TOOL_INFO_NAME = "tool_info"


def _schema_size(name: str) -> int:
    schema = parameter_schema(name)
    return len(json.dumps(schema, sort_keys=True, ensure_ascii=False)) if schema else 0


def catalog_with_details(*, enabled: frozenset[str] | set[str] | None = None, enabled_flag: bool = True) -> list[dict]:
    """The catalog the model sees, with deferred/shrunk entries when enabled.

    ``enabled_flag=False`` returns exactly ``catalog()``'s output (the
    frozen shape) -- the flag-off path is a passthrough, never a copy with
    different keys.
    """
    entries = catalog(enabled=enabled)
    if not enabled_flag:
        return entries
    detailed: list[dict] = []
    for entry in entries:
        name = entry["name"]
        size = _schema_size(name)
        if size <= DEFER_THRESHOLD_BYTES:
            detailed.append(entry)
            continue
        summary = {
            **entry,
            "deferred": True,
            "schema_bytes": size,
            "parameters": [],
            "summary": (
                f"{len(TOOL_PARAMETERS.get(name, ()))} parameters; full declaration via "
                f"{TOOL_INFO_NAME}(name={name!r})"
            ),
        }
        detailed.append(summary)
    return detailed


def tool_info_payload(name: str) -> dict | None:
    """The on-demand full declaration for one tool (the lookup's payload).

    Unknown names return None -- never an invented schema. Disabled tools are
    already absent from the catalog the model was given, so a lookup for one
    is simply unknown here too.
    """
    schema = parameter_schema(name)
    if schema is None:
        return None
    policy = catalog()
    entry = next((item for item in policy if item["name"] == schema["name"]), None)
    return {"tool": schema["name"], "schema": schema, "policy": entry}

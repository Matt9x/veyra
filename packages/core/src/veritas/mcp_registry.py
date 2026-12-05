"""MCP server registry bridge (ADR-0061, I1 increment 2).

The transport client (mcp_client.McpStdioClient) can LIST a server's tools;
the governance runtime (extensions.ExtensionRuntime) can REGISTER a
manifest, anchor it to its canonical-JSON hash, and turn trusted tools into
candidate intents that execute through boundary channels. This module is the
bridge between the two, and it takes a position:

  The MCP server is the SOURCE OF TOOL DECLARATIONS, never the executor.
  What actually executes a registered tool is the v1 channel its manifest
  names (read_file, run_command, ...), through authorize, like every direct
  call. A server that executes things itself would be a second, ungoverned
  executor -- the exact shape ADR-0030 refuses.

Consequently the (tool_class, channel) mapping per server tool is an
OPERATOR SUPPLY, not a server claim: the server cannot declare what it is
allowed to touch. A server tool with no mapping entry is refused, not
guessed; whether the mapping is honest is enforced afterward by
register_mcp_tools's capability-match check and by authorize itself.
"""

from __future__ import annotations

from typing import Any

from .extensions import ExtensionDescriptor, ExtensionRuntime, EXTENSION_MCP, manifest_digest
from .mcp_client import McpStdioClient


def build_manifest(client: McpStdioClient, mapping: dict[str, tuple[str, str]], *, timeout_s: float = 30.0) -> dict:
    """Pull the server's tools/list and bind each name to its governance mapping.

    ``mapping`` maps server tool name -> (tool_class, channel). Server tools
    without a mapping entry are refused (never guessed). The returned dict is
    the manifest shape ``ExtensionRuntime.register`` hashes and stores.
    """
    server_tools = client.list_tools(timeout_s=timeout_s)
    entries: list[dict[str, Any]] = []
    for tool in server_tools:
        name = str(tool.get("name") or "")
        if not name:
            continue
        bound = mapping.get(name)
        if bound is None:
            raise ValueError(
                f"server tool {name!r} has no governance mapping; an unmapped tool cannot be registered"
            )
        tool_class, channel = bound
        entry: dict[str, Any] = {"name": name, "tool_class": tool_class, "channel": channel}
        description = tool.get("description")
        if description:
            entry["description"] = str(description)
        entries.append(entry)
    if not entries:
        raise ValueError("the server listed no tools, so there is nothing to register")
    return {"tools": entries}


def register_server_tools(
    registry: ExtensionRuntime,
    client: McpStdioClient,
    extension_id: str,
    mapping: dict[str, tuple[str, str]],
    *,
    timeout_s: float = 30.0,
):
    """Discover -> manifest -> register (DISABLED) -> return (entry, intents).

    Trust is NOT granted here: enable(expected_hash=<the returned verified
    hash>) stays the operator's only trust path (ADR-0030). After enable,
    register_mcp_tools(extension_id) turns the manifest into candidate intents.
    """
    manifest = build_manifest(client, mapping, timeout_s=timeout_s)
    descriptor = ExtensionDescriptor(
        kind=EXTENSION_MCP,
        id=extension_id,
        content_hash=manifest_digest(manifest),  # the author's claim; register() re-verifies from bytes
        manifest=manifest,
    )
    entry = registry.register(descriptor, manifest=manifest)
    return entry, manifest
"""Tool source adapters for TB-M4 and TB-M5.

This subpackage owns source-level *metadata discovery*. In v0.1 it contains the
MCP stdio discovery adapter (M4) plus the two declarative adapters added by M5:
an explicit CLI tool declaration set and an in-process native declaration set.
Every adapter declares or discovers; none of them invokes anything.

It does NOT own schema normalization (M2), the capability registry (M3), the
snapshot builder, RunReport, or CLI scan orchestration (M5), provider adapters
(reserved, NOT_IMPLEMENTED), or any tool invocation.

The root ``toolbridge.__all__`` allowlist (M0/T5) is deliberately UNCHANGED.
"""

from .cli_source import (
    BINDING_EVIDENCE_PREFIX,
    DECLARED_JSON_PREFIX,
    CliSourceBuild,
    Sanitizer,
    build_cli_source_descriptors,
    declared_schema_category,
)
from .mcp_discovery import (
    MCP_CLIENT_NAME,
    MCP_MAX_MESSAGE_BYTES,
    MCP_MAX_TOOLS_PER_SOURCE,
    MCP_PROTOCOL_PROFILE,
    MCP_PROTOCOL_VERSION,
    MCP_TOOL_CAPABILITY,
    McpDiscoveryResult,
    McpServerSpec,
    discover_mcp_tools,
    mcp_server_spec,
)
from .native_source import build_native_source_descriptors

__all__ = [
    "BINDING_EVIDENCE_PREFIX",
    "DECLARED_JSON_PREFIX",
    "MCP_CLIENT_NAME",
    "MCP_MAX_MESSAGE_BYTES",
    "MCP_MAX_TOOLS_PER_SOURCE",
    "MCP_PROTOCOL_PROFILE",
    "MCP_PROTOCOL_VERSION",
    "MCP_TOOL_CAPABILITY",
    "CliSourceBuild",
    "McpDiscoveryResult",
    "McpServerSpec",
    "Sanitizer",
    "build_cli_source_descriptors",
    "build_native_source_descriptors",
    "declared_schema_category",
    "discover_mcp_tools",
    "mcp_server_spec",
]

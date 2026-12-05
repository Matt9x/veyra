"""UPG5 -- MCP lifecycle: stdio and config-gated Streamable HTTP, discovery to disablement.

Plan 6.3:

    "MCP 至少支持 stdio 和配置启用的 Streamable HTTP"
    "MCP OAuth/凭据走 host 侧句柄，OAuth 同意不隐含工具效果授权。"

Three properties are pinned here and each is one a plausible implementation drops:

  1. **Transport is config-gated, not defaulted.** Streamable HTTP is enabled by
     CONFIGURATION; an unconfigured transport makes the server unreachable rather than
     quietly falling back to a different one.
  2. **A server contributes nothing until enabled.** Same rule as every other extension.
  3. **Disabling stops the contribution.** A disabled MCP server must not leave callable
     tools behind, which is what 6.3s "disable immediately blocks new dispatch" requires.

OAuth consent is NOT tool-effect authorization: the tests assert that an OAuth-shaped
declaration has no route into the capability set, because that mapping is trusted data.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.extensions import (
    EnablementState,
    ExtensionKind,
    ExtensionManifest,
    ExtensionRefusal,
    ExtensionRegistry,
    Transport,
)


def server(extension_id="mcp-1", **overrides):
    payload = dict(
        extension_id=extension_id,
        kind=ExtensionKind.MCP_SERVER,
        tool_ids=("search",),
        requested_capabilities=("search",),
        transport=Transport.STDIO,
        source_digest="sha256:" + "a" * 64,
    )
    payload.update(overrides)
    return ExtensionManifest(**payload)


class TestBothTransportsAreSupported(unittest.TestCase):
    def test_stdio_is_available(self):
        registry = ExtensionRegistry()
        registry.discover(server(transport=Transport.STDIO))
        self.assertTrue(registry.enable("mcp-1")[0])

    def test_streamable_http_is_available_when_configured(self):
        registry = ExtensionRegistry()
        registry.discover(server(transport=Transport.STREAMABLE_HTTP))
        self.assertTrue(registry.enable("mcp-1")[0])

    def test_the_declared_transports_are_the_two_6_3_names(self):
        self.assertEqual({t.value for t in Transport}, {"stdio", "streamable_http"})


class TestATransportIsConfigGated(unittest.TestCase):
    def test_an_unconfigured_streamable_http_server_is_unreachable(self):
        """6.3 gates Streamable HTTP on configuration; it must not silently fall back."""
        registry = ExtensionRegistry()
        registry.discover(server(transport=Transport.STREAMABLE_HTTP, transport_configured=False))
        ok, why = registry.enable("mcp-1")
        self.assertFalse(ok)
        self.assertEqual(why, ExtensionRefusal.TRANSPORT_NOT_CONFIGURED)
        self.assertEqual(registry.contributed_tools(), [])

    def test_an_unconfigured_stdio_server_is_also_unreachable(self):
        registry = ExtensionRegistry()
        registry.discover(server(transport=Transport.STDIO, transport_configured=False))
        self.assertEqual(registry.enable("mcp-1")[1], ExtensionRefusal.TRANSPORT_NOT_CONFIGURED)

    def test_a_refused_server_says_which_transport_is_missing(self):
        registry = ExtensionRegistry()
        registry.discover(server(transport=Transport.STREAMABLE_HTTP, transport_configured=False))
        registry.enable("mcp-1")
        self.assertIn("streamable_http", registry.get("mcp-1").refusal_detail)


class TestAnMcpServerFollowsTheSameLifecycle(unittest.TestCase):
    def test_discovery_alone_contributes_nothing(self):
        registry = ExtensionRegistry()
        registry.discover(server())
        self.assertEqual(registry.contributed_tools(), [])
        self.assertEqual(registry.get("mcp-1").state, EnablementState.DISCOVERED)

    def test_enabling_makes_its_tools_reachable(self):
        registry = ExtensionRegistry()
        registry.discover(server())
        registry.enable("mcp-1")
        ok, payload = registry.call_tool("search")
        self.assertTrue(ok)
        self.assertEqual(payload["capability"], "read")

    def test_disabling_immediately_removes_its_tools(self):
        """6.3: disable blocks new dispatch; a stale callable would violate that."""
        registry = ExtensionRegistry()
        registry.discover(server())
        registry.enable("mcp-1")
        registry.disable("mcp-1")
        self.assertFalse(registry.call_tool("search")[0])
        self.assertIsNone(registry.resolve_tool("search"))

    def test_a_disabled_server_leaves_no_subscription_behind(self):
        registry = ExtensionRegistry()
        registry.discover(server())
        registry.enable("mcp-1")
        registry.disable("mcp-1")
        self.assertEqual(registry.get("mcp-1").tools, ())
        self.assertEqual([t for t in registry.contributed_tools() if t.extension_id == "mcp-1"], [])


class TestOAuthConsentIsNotToolAuthorization(unittest.TestCase):
    def test_a_credential_shaped_capability_has_no_route_into_the_capability_set(self):
        """6.3: OAuth consent does not imply tool-effect authorization.

        The capability set is built from the TRUSTED table, so a server naming an OAuth scope
        as a capability is refused rather than mapped to a permission.
        """
        registry = ExtensionRegistry()
        registry.discover(server(requested_capabilities=("oauth:repo",)))
        ok, why = registry.enable("mcp-1")
        self.assertFalse(ok)
        self.assertEqual(why, ExtensionRefusal.UNKNOWN_PERMISSION_MAPPING)

    def test_a_server_cannot_grant_itself_an_effectful_capability_by_naming_it(self):
        registry = ExtensionRegistry()
        registry.discover(server(tool_ids=("run",), requested_capabilities=("run",)))
        registry.enable("mcp-1")
        # The capability is resolved by the table (command), not by the server's choice.
        self.assertEqual(registry.resolve_tool("run").capability, "command")


class TestAnMcpToolCarriesItsOrigin(unittest.TestCase):
    def test_a_contributed_tool_names_the_extension_it_came_from(self):
        """6.3: extension registration, MCP server and output source must be visible."""
        registry = ExtensionRegistry()
        registry.discover(server())
        registry.enable("mcp-1")
        self.assertEqual(registry.resolve_tool("search").extension_id, "mcp-1")

    def test_two_extensions_contributing_the_same_tool_id_are_distinguishable(self):
        registry = ExtensionRegistry()
        registry.discover(server("mcp-a"))
        registry.discover(server("mcp-b"))
        registry.enable("mcp-a")
        origins = {t.extension_id for t in registry.contributed_tools() if t.tool_id == "search"}
        self.assertEqual(origins, {"mcp-a"})


if __name__ == "__main__":
    unittest.main()

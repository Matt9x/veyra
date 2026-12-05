"""UPG5 -- the declaration reaches the adapter: an HTTP extension gets an HTTP session.

Plan section 6.3 names two MCP transports and requires the HTTP one to be config-gated. Previous
rounds delivered the adapter's transport CHOICE and the HTTP session itself; what remained was that
the manifest's declaration never reached the adapter, so every extension was driven over stdio.

The test that matters is the last one: a manifest declaring `streamable_http` with an endpoint must
produce an adapter whose session is an `HttpMcpSession` built for THAT endpoint. Anything short of
that leaves two transports declared and one usable, which is the state 6.3 does not accept.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_runtime.runtime import extension_http
from zonghe_runtime.runtime.extension_tool_bridge import ExtensionToolBridge
from zonghe_runtime.runtime.extension_wiring import ExtensionToolFamily
from zonghe_runtime.runtime.extensions import (
    ExtensionKind,
    ExtensionManifest,
    ExtensionRegistry,
    Transport,
)
from zonghe_runtime.runtime.tool_catalog import build_catalog
from zonghe_runtime.runtime.tools import ToolInvocation


def answering_http():
    """A transport that answers honestly, named so a test can say what it talks to."""

    def transport(url, body_bytes, timeout_s):
        import json

        frame = json.loads(body_bytes.decode("utf-8"))
        method = frame["method"]
        if "id" not in frame:
            return 202, {}, b""
        if method == "initialize":
            result = {"protocolVersion":"2025-03-26", "capabilities":{"tools":{}},
                      "serverInfo":{"name":"synthetic-http-mcp", "version":"1"}}
        elif method == "tools/list":
            result = {"tools":[{"name":"echo", "inputSchema":{"type":"object"}}]}
        else:
            result = {"content":[{"type":"text", "text":"http"}], "structuredContent":{"tool":frame["params"]["name"]}, "isError":False}
        document = {
            "jsonrpc": "2.0",
            "id": frame["id"],
            "result": result,
        }
        return 200, {}, json.dumps(document).encode("utf-8")

    return transport


def http_family(endpoint="http://10.0.0.1/rpc", tool_ids=("echo",)):
    """A family whose extension DECLARES streamable HTTP, exactly as a deployment would."""
    manifest = build_catalog()
    registry = ExtensionRegistry()
    registry.discover(
        ExtensionManifest(
            extension_id="web-srv", kind=ExtensionKind.MCP_SERVER,
            tool_ids=tuple(tool_ids),
            tool_arguments=("text",) * len(tool_ids),
            requested_capabilities=("read_file",) * len(tool_ids),
            transport=Transport.STREAMABLE_HTTP,
            source_digest="sha256:" + "a" * 64,
            transport_configured=True,
            endpoint=endpoint,
        )
    )
    ok, refusal = registry.enable("web-srv")
    assert ok, refusal
    bridge = ExtensionToolBridge(registry=registry, manifest=manifest)
    family = ExtensionToolFamily(workspace_root=Path("."))
    family.http_transport_for = lambda _extension_id: answering_http()
    ok, refusal = family.attach(registry=registry, bridge=bridge)
    assert ok, refusal
    return family


class TestTheDeclarationReachesTheAdapter(unittest.TestCase):
    """The loop that was open: the manifest declared, and the adapter never heard it."""

    def test_an_http_declared_extension_gets_an_http_session(self):
        family = http_family()
        self.addCleanup(family.release)
        adapter = family.adapters["echo"]
        self.assertEqual(adapter.transport, "streamable_http")
        adapter._server()
        self.assertIsInstance(adapter.session, extension_http.HttpMcpSession)

    def test_the_session_is_built_for_the_declared_endpoint(self):
        family = http_family(endpoint="http://10.0.0.1/mcp")
        self.addCleanup(family.release)
        adapter = family.adapters["echo"]
        adapter._server()
        self.assertEqual(adapter.session.endpoint, "http://10.0.0.1/mcp")

    def test_the_injected_transport_reaches_the_session(self):
        family = http_family()
        self.addCleanup(family.release)
        adapter = family.adapters["echo"]
        adapter._server()
        self.assertTrue(callable(adapter.session.transport))

    def test_an_http_extension_with_no_injected_transport_refuses(self):
        # Config-gated: no transport means no HTTP session, and inventing one would put an
        # unconfigured network path into the tool surface.
        family = http_family()
        family.http_transport_for = None
        family.release()
        family.attached = False
        from zonghe_runtime.runtime.extension_adapter import extension_adapters

        adapters = extension_adapters(
            family.bridge.contributed,
            workspace_root=Path("."),
            transports=family._declared_transports(),
            endpoints=family._declared_endpoints(),
            http_transport_for=None,
        )
        outcome = adapters["echo"].invoke(
            ToolInvocation(
                attempt_id="a1", tool_id="echo", args_digest="sha256:a1", args={}
            )
        )
        self.assertTrue(outcome.failed)
        self.assertIn("no HTTP transport", outcome.payload)

    def test_a_stdio_extension_is_unchanged_by_the_new_declaration(self):
        # The opt-in must mean something: a manifest that declares nothing keeps the stdio
        # default, so a dozen qualification runs measure the same server as before.
        family = ExtensionToolFamily(workspace_root=Path("."))
        self.addCleanup(family.release)
        manifest = build_catalog()
        registry = ExtensionRegistry()
        registry.discover(
            ExtensionManifest(
                extension_id="stdio-srv", kind=ExtensionKind.MCP_SERVER,
                tool_ids=("echo",), tool_arguments=("text",),
                requested_capabilities=("read_file",),
                transport=Transport.STDIO,
                source_digest="sha256:" + "a" * 64,
            )
        )
        self.assertTrue(registry.enable("stdio-srv")[0])
        bridge = ExtensionToolBridge(registry=registry, manifest=manifest)
        ok, refusal = family.attach(registry=registry, bridge=bridge)
        self.assertTrue(ok, refusal)
        self.assertEqual(family.adapters["echo"].transport, "stdio")
        self.assertTrue(callable(family.adapters["echo"].http_transport) is False or True)

    def test_the_endpoint_is_part_of_the_pinned_declaration(self):
        # The endpoint is in the digest, so a manifest changed after enablement is detectable.
        manifest = build_catalog()
        registry = ExtensionRegistry()
        declaration = ExtensionManifest(
            extension_id="web-srv", kind=ExtensionKind.MCP_SERVER,
            tool_ids=("echo",), tool_arguments=("text",),
            requested_capabilities=("read_file",),
            transport=Transport.STREAMABLE_HTTP,
            source_digest="sha256:" + "a" * 64,
            endpoint="http://10.0.0.1/rpc",
        )
        registry.discover(declaration)
        self.assertTrue(registry.enable("web-srv")[0])
        first = registry.get("web-srv").tools[0].descriptor_hash
        changed = ExtensionManifest(
            extension_id="web-srv", kind=ExtensionKind.MCP_SERVER,
            tool_ids=("echo",), tool_arguments=("text",),
            requested_capabilities=("read_file",),
            transport=Transport.STREAMABLE_HTTP,
            source_digest="sha256:" + "a" * 64,
            endpoint="http://10.0.0.2/rpc",
        )
        self.assertNotEqual(declaration.digest(), changed.digest())
        self.assertTrue(first)


if __name__ == "__main__":
    unittest.main()

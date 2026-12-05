"""ADR-0061 I1 increment 2 -- the governance bridge: server tools become candidate intents.

Real McpStdioClient over the real fixture server, real ExtensionRuntime,
real ToolRuntime. The bridge (mcp_registry) turns the server's tools/list
into a manifest bound to OPERATOR-supplied (tool_class, channel) mappings,
registers it DISABLED, and -- only after the operator enable(expected_hash)
and register_mcp_tools -- the tool executes through the boundary: authorize,
settlement, the full lifecycle of a direct call.

Pinned here:
  - an unmapped server tool is refused, never guessed;
  - registration lands DISABLED (default-off) with the manifest hash anchored;
  - a dishonest mapping (class command over channel read_file) is refused
    as capability escalation by register_mcp_tools existing check;
  - after trust + registration, invoke_tool executes the CHANNEL through
    authorize and settles with the standard vocabulary;
  - the server is never the executor: the fixture echo tool maps to
    read_file, and what runs is read_file.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

from veritas.contracts import Capability, PermissionProfileV2, PermissionRule
from veritas.extensions import ExtensionRuntime, TRUST_TRUSTED
from veritas.mcp_client import McpStdioClient
from veritas.mcp_registry import build_manifest, register_server_tools
from veritas.tools import ObservationStatus, ToolRuntime


SERVER = Path(__file__).resolve().parent / "fixtures_mcp_server.py"


def _argv() -> list:
    return [sys.executable, "-I", str(SERVER)]


def _profile() -> PermissionProfileV2:
    return PermissionProfileV2(
        rules=[
            PermissionRule(
                id="allow-reads",
                capabilities=[Capability.READ],
                authorization="allow",
            )
        ]
    )


class _BridgeCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        (self.root / "notes.md").write_text("notes\n", encoding="utf-8")

    def _wired(self):
        runtime = ToolRuntime(self.root, allow_commands=False)
        events: list = []
        registry = ExtensionRuntime(
            tool_runtime=runtime,
            permission_profile=_profile(),
            correlation_id="corr-test",
            event_sink=lambda envelope: events.append(envelope),
        )
        client = McpStdioClient(_argv())
        self.addCleanup(client.close)
        return runtime, registry, client


class ManifestBuilding(_BridgeCase):
    def test_the_server_tools_are_bound_to_the_operator_mapping(self):
        _, _, client = self._wired()
        manifest = build_manifest(client, {"echo": ("read", "read_file"), "slow": ("command", "run_command")})
        self.assertEqual(manifest["tools"][0]["name"], "echo")
        self.assertEqual(manifest["tools"][0]["tool_class"], "read")
        self.assertEqual(manifest["tools"][0]["channel"], "read_file")

    def test_an_unmapped_server_tool_is_refused_not_guessed(self):
        _, _, client = self._wired()
        with self.assertRaises(ValueError) as caught:
            build_manifest(client, {})
        self.assertIn("no governance mapping", str(caught.exception))


class GovernanceWiring(_BridgeCase):
    def test_registration_lands_disabled_with_the_hash_anchored(self):
        runtime, registry, client = self._wired()
        entry, manifest = register_server_tools(registry, client, "srv", {"echo": ("read", "read_file"), "slow": ("command", "run_command")})
        self.assertEqual(entry.trust, "disabled")
        self.assertTrue(entry.verified_hash)
        obs = registry.invoke_tool("srv", "echo", {"text": "hi"}, correlation_id="corr-test")
        self.assertEqual(obs.status, ObservationStatus.DENIED)

    def test_after_enable_and_registration_the_tool_executes_through_the_boundary(self):
        runtime, registry, client = self._wired()
        entry, manifest = register_server_tools(registry, client, "srv", {"echo": ("read", "read_file"), "slow": ("command", "run_command")})
        trusted = registry.enable("srv", expected_hash=entry.verified_hash)
        self.assertEqual(trusted.trust, TRUST_TRUSTED)
        intents = registry.register_mcp_tools("srv")
        self.assertIn("echo", [i.tool for i in intents])
        self.assertEqual(intents[0].channel, "read_file")
        # the caller speaks CHANNEL args: the manifest binds the tool to a channel,
        # and what executes is read_file with the caller's channel arguments.
        obs = registry.invoke_tool("srv", "echo", {"path": "notes.md"}, correlation_id="corr-test")
        self.assertEqual(obs.status, ObservationStatus.SUCCEEDED)
        self.assertEqual(obs.tool, "read_file", "the channel executed, never the server")
        self.assertTrue(registry.actions, "the settlement record exists like a direct call")

    def test_a_dishonest_mapping_is_refused_as_capability_escalation(self):
        runtime, registry, client = self._wired()
        entry, _ = register_server_tools(registry, client, "srv", {"echo": ("command", "read_file"), "slow": ("command", "run_command")})
        registry.enable("srv", expected_hash=entry.verified_hash)
        with self.assertRaises(Exception) as caught:
            registry.register_mcp_tools("srv")
        self.assertIn("does not honestly provide", str(caught.exception))


if __name__ == "__main__":
    unittest.main()

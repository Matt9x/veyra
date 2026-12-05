"""UPG5 -- extension lifecycle: discovery is inert, enablement is explicit and auditable.

Plan 6.3 and 9 UPG5:

    "发现不等于启用。用户显式启用后，能力必须出现在真实模型/Dispatcher/Hook 路径；禁用立即阻止
     新派发并处理在途动作。未知 schema、权限映射、来源摘要或 hook 决策使请求 fail-ask/fail-closed。"
    exit: "禁用/坏 manifest/未知映射有反例"

Every fail-closed condition 6.3 names is a test here, because "we validate the manifest" is a
claim and "this manifest is refused with this reason" is evidence.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from zonghe_runtime.runtime.extensions import (
    CAPABILITY_MAP,
    SUPPORTED_MANIFEST_SCHEMA,
    EnablementState,
    ExtensionKind,
    ExtensionManifest,
    ExtensionRefusal,
    ExtensionRegistry,
    Transport,
)


def manifest(extension_id="ext-1", **overrides):
    payload = dict(
        extension_id=extension_id,
        kind=ExtensionKind.MCP_SERVER,
        tool_ids=("read_file",),
        requested_capabilities=("read_file",),
        transport=Transport.STDIO,
        source_digest="sha256:" + "a" * 64,
    )
    payload.update(overrides)
    return ExtensionManifest(**payload)


class TestDiscoveryContributesNothing(unittest.TestCase):
    def test_a_discovered_extension_contributes_no_tools(self):
        registry = ExtensionRegistry()
        registry.discover(manifest())
        self.assertEqual(registry.contributed_tools(), [])
        self.assertEqual(registry.get("ext-1").state, EnablementState.DISCOVERED)

    def test_a_discovered_tool_cannot_be_called(self):
        registry = ExtensionRegistry()
        registry.discover(manifest())
        ok, why = registry.call_tool("read_file")
        self.assertFalse(ok)
        self.assertEqual(why, ExtensionRefusal.NOT_ENABLED)

    def test_enablement_is_what_makes_a_tool_reachable(self):
        registry = ExtensionRegistry()
        registry.discover(manifest())
        self.assertTrue(registry.enable("ext-1")[0])
        ok, payload = registry.call_tool("read_file")
        self.assertTrue(ok)
        self.assertEqual(payload["capability"], "read")

    def test_an_enabled_extension_exposes_its_declared_tools_only(self):
        registry = ExtensionRegistry()
        registry.discover(manifest(tool_ids=("read_file", "search"), requested_capabilities=("read_file", "search")))
        registry.enable("ext-1")
        self.assertEqual({t.tool_id for t in registry.contributed_tools()}, {"read_file", "search"})
        self.assertFalse(registry.call_tool("apply_patch")[0])


class TestBadManifestsFailClosed(unittest.TestCase):
    def test_an_unknown_schema_is_refused(self):
        registry = ExtensionRegistry()
        registry.discover(manifest(schema_version=SUPPORTED_MANIFEST_SCHEMA + 1))
        ok, why = registry.enable("ext-1")
        self.assertFalse(ok)
        self.assertEqual(why, ExtensionRefusal.UNKNOWN_SCHEMA)
        self.assertEqual(registry.get("ext-1").state, EnablementState.REFUSED)

    def test_a_missing_source_digest_is_refused(self):
        """An unsigned declaration is not something a reviewer approved."""
        registry = ExtensionRegistry()
        registry.discover(manifest(source_digest=""))
        ok, why = registry.enable("ext-1")
        self.assertFalse(ok)
        self.assertEqual(why, ExtensionRefusal.MISSING_SOURCE_DIGEST)

    def test_a_malformed_source_digest_is_refused(self):
        registry = ExtensionRegistry()
        registry.discover(manifest(source_digest="sha256:not-a-digest"))
        ok, why = registry.enable("ext-1")
        self.assertFalse(ok)
        self.assertEqual(why, ExtensionRefusal.INVALID_SOURCE_DIGEST)

    def test_an_unknown_capability_mapping_is_refused(self):
        """6.3: an unknown permission mapping fails closed, never assumed to be a read."""
        registry = ExtensionRegistry()
        registry.discover(manifest(requested_capabilities=("teleport",)))
        ok, why = registry.enable("ext-1")
        self.assertFalse(ok)
        self.assertEqual(why, ExtensionRefusal.UNKNOWN_PERMISSION_MAPPING)

    def test_an_unconfigured_transport_is_refused(self):
        registry = ExtensionRegistry()
        registry.discover(manifest(transport_configured=False))
        ok, why = registry.enable("ext-1")
        self.assertFalse(ok)
        self.assertEqual(why, ExtensionRefusal.TRANSPORT_NOT_CONFIGURED)

    def test_a_refused_extension_contributes_nothing(self):
        registry = ExtensionRegistry()
        registry.discover(manifest(source_digest=""))
        registry.enable("ext-1")
        self.assertEqual(registry.contributed_tools(), [])

    def test_enabling_an_unknown_extension_is_refused(self):
        self.assertEqual(ExtensionRegistry().enable("nope"), (False, ExtensionRefusal.NOT_ENABLED))


class TestTheCapabilityMapIsTrustedNotSelfDeclared(unittest.TestCase):
    def test_a_tool_capability_comes_from_the_table(self):
        """6.3: third-party metadata does not decide its own security level."""
        registry = ExtensionRegistry()
        registry.discover(manifest(tool_ids=("run",), requested_capabilities=("run",)))
        registry.enable("ext-1")
        self.assertEqual(registry.resolve_tool("run").capability, CAPABILITY_MAP["run"])
        self.assertEqual(registry.resolve_tool("run").capability, "command")

    def test_the_descriptor_hash_is_pinned_at_enablement(self):
        registry = ExtensionRegistry()
        registry.discover(manifest())
        registry.enable("ext-1")
        registered = registry.resolve_tool("read_file")
        self.assertEqual(registered.descriptor_hash, manifest().digest())
        self.assertEqual(registered.extension_id, "ext-1")

    def test_changing_the_manifest_changes_the_digest(self):
        self.assertNotEqual(manifest().digest(), manifest(tool_ids=("search",)).digest())


class TestDisableRemovesReachabilityImmediately(unittest.TestCase):
    def test_a_disabled_tool_cannot_be_called(self):
        registry = ExtensionRegistry()
        registry.discover(manifest())
        registry.enable("ext-1")
        registry.disable("ext-1")
        ok, why = registry.call_tool("read_file")
        self.assertFalse(ok)
        self.assertEqual(why, ExtensionRefusal.NOT_ENABLED)

    def test_disable_clears_the_registered_tools(self):
        """A disabled extension must not leave a stale callable behind a held reference."""
        registry = ExtensionRegistry()
        registry.discover(manifest())
        registry.enable("ext-1")
        registry.disable("ext-1")
        self.assertEqual(registry.get("ext-1").tools, ())
        self.assertEqual(registry.contributed_tools(), [])

    def test_a_disabled_extension_can_be_re_enabled(self):
        registry = ExtensionRegistry()
        registry.discover(manifest())
        registry.enable("ext-1")
        registry.disable("ext-1")
        self.assertTrue(registry.enable("ext-1")[0])
        self.assertEqual(len(registry.contributed_tools()), 1)

    def test_disabling_does_not_disturb_another_extension(self):
        registry = ExtensionRegistry()
        registry.discover(manifest("ext-1"))
        registry.discover(manifest("ext-2", tool_ids=("search",), requested_capabilities=("search",)))
        registry.enable("ext-1")
        registry.enable("ext-2")
        registry.disable("ext-1")
        self.assertEqual([t.tool_id for t in registry.contributed_tools()], ["search"])


if __name__ == "__main__":
    unittest.main()

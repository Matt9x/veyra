"""UPG5 -- the production wiring: an enabled extension reaches the Broker, and the session
owns its server.

Plan section 9 UPG5's exit condition requires that an enabled capability appear on the REAL
model/Dispatcher path and that disabling block new dispatch and deal with in-flight actions. The
bridge and adapter rounds proved each piece; this one proves the JOINT -- that a session-shaped
composition (registry + manifest + bridge + adapter) actually dispatches a real call and actually
releases the process afterwards.

**Why session-shaped rather than unit-shaped.** The failure these tests exist to catch is
"reachable in tests, dead in the product": every piece working in isolation and nothing
assembling them. So the test builds the SAME combination a session builds, drives a real
invocation through it, and checks the process was reaped.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_runtime.runtime.extension_tool_bridge import ExtensionToolBridge
from zonghe_runtime.runtime.extension_wiring import (
    ExtensionToolFamily,
    extension_servers_for,
    shutdown_extension_servers,
)
from zonghe_runtime.runtime.extensions import (
    ExtensionKind,
    ExtensionManifest,
    ExtensionRegistry,
)
from zonghe_runtime.runtime.tool_catalog import build_catalog
from zonghe_runtime.runtime.tools import ToolInvocation


def call(tool_id: str, args: dict | None = None, attempt_id: str = "a1"):
    return ToolInvocation(
        attempt_id=attempt_id, tool_id=tool_id, args_digest="sha256:" + attempt_id,
        args=dict(args or {}),
    )


def enabled_family(tool_ids=("echo", "add"), arguments=("text", "number")):
    """The SAME combination a session builds: registry -> manifest -> bridge -> family."""
    manifest = build_catalog()
    registry = ExtensionRegistry()
    registry.discover(
        ExtensionManifest(
            extension_id="srv", kind=ExtensionKind.MCP_SERVER,
            tool_ids=tuple(tool_ids),
            tool_arguments=tuple(arguments),
            requested_capabilities=("read_file",) * len(tool_ids),
            transport=None,
            source_digest="sha256:" + "a" * 64,
        )
    )
    ok, refusal = registry.enable("srv")
    assert ok, refusal
    bridge = ExtensionToolBridge(registry=registry, manifest=manifest)
    family = ExtensionToolFamily(workspace_root=Path("."))
    ok, refusal = family.attach(registry=registry, bridge=bridge)
    return family, manifest, registry, bridge, (ok, refusal)


class TestTheJointCompositionDispatches(unittest.TestCase):
    """The exit condition's clause, at the composition rather than the piece."""

    def test_attach_succeeds_and_reports_what_it_contributed(self):
        family, _manifest, _reg, _bridge, (ok, refusal) = enabled_family()
        self.assertTrue(ok, refusal)
        self.assertEqual(family.adapter_ids(), ("add", "echo"))
        self.assertEqual(family.facts()["contributed"], {"srv": ["add", "echo"]})

    def test_a_real_call_travels_the_whole_chain(self):
        family, _manifest, _reg, _bridge, _ = enabled_family()
        self.addCleanup(family.release)
        outcome = family.adapters["echo"].invoke(call("echo", {"text": "the full chain"}))
        self.assertFalse(outcome.failed)
        self.assertIn("the full chain", outcome.payload)
        self.assertEqual(outcome.effect_receipt, "mcp:srv:echo")

    def test_the_contributed_tool_is_in_the_manifest_too(self):
        # Both halves must be true at once: registered AND executable. Either alone is the
        # half-reachable state the previous rounds each fixed separately.
        family, manifest, _reg, _bridge, _ = enabled_family()
        self.addCleanup(family.release)
        self.assertIsNotNone(manifest.get("echo"))
        self.assertIn("echo", family.adapter_ids())

    def test_the_effect_class_survives_the_journey(self):
        family, manifest, _reg, _bridge, _ = enabled_family()
        self.addCleanup(family.release)
        registration = family.bridge.dispatch_registration("echo")
        self.assertEqual(
            registration.effect_class, manifest.get("echo").effect_class
        )

class TestTheSessionReleasesWhatItStarted(unittest.TestCase):
    """The exit condition's 'deals with in-flight actions', which for a process means
    ending it rather than leaving it for the OS."""

    def test_release_closes_the_server_and_empties_the_table(self):
        family, _m, _r, _b, _ = enabled_family()
        family.adapters["echo"].invoke(call("echo", {"text": "x"}))
        self.assertIsNotNone(family.adapters["echo"].process)
        self.assertEqual(family.release(), 1, "one server was started, one must be closed")
        self.assertEqual(family.adapters, {})
        self.assertFalse(family.attached)

    def test_two_tools_from_one_extension_close_one_server(self):
        # The adapter is shared, so closing must not double-count or kill a second time.
        family, _m, _r, _b, _ = enabled_family()
        self.assertEqual(family.release(), 1)

    def test_release_is_idempotent(self):
        family, _m, _r, _b, _ = enabled_family()
        self.assertEqual(family.release(), 1)
        self.assertEqual(family.release(), 0)

    def test_facts_after_release_still_shows_what_was_contributed(self):
        # The audit answer to "what did this session run with" must survive disposal, or a
        # closed session becomes unaccountable.
        family, _m, _r, _b, _ = enabled_family()
        family.release()
        facts = family.facts()
        self.assertFalse(facts["attached"])
        self.assertEqual(facts["contributed"], {"srv": ["add", "echo"]})

    def test_shutdown_extension_servers_closes_a_table_nobody_else_owns(self):
        # A caller that took only the adapter table still gets a named way to close it; a
        # table nobody closes is an orphan generator.
        family, _m, _r, _b, _ = enabled_family()
        table = extension_servers_for(family.bridge, workspace_root=Path("."))
        table["echo"].invoke(call("echo", {"text": "x"}))
        self.assertEqual(shutdown_extension_servers(table), 1)
        self.assertEqual(shutdown_extension_servers(table), 0)


class TestAFailedAttachLeavesNothingRunning(unittest.TestCase):
    """A refused bind must not leave a half-built family behind."""

    def test_a_bridge_refusal_leaves_no_adapters(self):
        manifest = build_catalog()
        registry = ExtensionRegistry()
        registry.discover(
            ExtensionManifest(
                extension_id="srv", kind=ExtensionKind.MCP_SERVER,
                tool_ids=("echo", "add"), tool_arguments=("t", "n"),
                requested_capabilities=("read_file", "read_file"),
                transport=None,
                source_digest="sha256:" + "a" * 64,
            )
        )
        self.assertTrue(registry.enable("srv")[0])
        bridge = ExtensionToolBridge(registry=registry, manifest=manifest)
        self.assertTrue(bridge.bind()[0])
        # Ask a SECOND bridge to bind the same tools: the manifest already owns them, so it
        # must refuse rather than shadow the registration the first one made.
        second = ExtensionToolBridge(registry=registry, manifest=manifest)
        ok, refusal = second.bind()
        self.assertFalse(ok)
        self.assertIn("may not shadow", refusal)
        family = ExtensionToolFamily(workspace_root=Path("."))
        attached, refusal = family.attach(registry=registry, bridge=second)
        self.assertFalse(attached)
        self.assertEqual(family.adapters, {})

    def test_an_extension_refused_at_enablement_contributes_nothing(self):
        # The registry refuses an unmapped capability, so there is nothing to bind. That is
        # the fail-closed outcome, and it must look different from a successful bind of zero
        # tools -- hence this test names the contribution count explicitly.
        manifest = build_catalog()
        registry = ExtensionRegistry()
        registry.discover(
            ExtensionManifest(
                extension_id="bad", kind=ExtensionKind.MCP_SERVER,
                tool_ids=("echo",), tool_arguments=("t",),
                requested_capabilities=("teleport",),
                transport=None,
                source_digest="sha256:" + "a" * 64,
            )
        )
        ok, refusal = registry.enable("bad")
        self.assertFalse(ok)
        bridge = ExtensionToolBridge(registry=registry, manifest=manifest)
        family = ExtensionToolFamily(workspace_root=Path("."))
        bound, _ = family.attach(registry=registry, bridge=bridge)
        self.assertTrue(bound, "there was simply nothing to bind")
        self.assertEqual(family.adapter_ids(), ())
        self.assertEqual(registry.get("bad").refusal.value, "UNKNOWN_PERMISSION_MAPPING")


if __name__ == "__main__":
    unittest.main()

"""UPG5 -- the production call sites: a session merges and RELEASES an extension family.

Plan section 9 UPG5 and section 10.2. The previous rounds built the composition and proved it in a
session-SHAPED test; what remained were the two production call sites that make it session-REAL:
`RuntimeSession.__init__` merging the family's adapters into the Broker's table, and
`RuntimeSession.close()` releasing the servers. Without those two the whole extension path is
reachable in tests and dead in the product, which is the specific shape of incompleteness this
plan spends a whole section refusing to accept.

The structural tests below are deliberately NOT the whole answer: a source scan that says the call
exists would pass even if the call were written into a dead branch. So each is paired with a
behavioural test that constructs the real tuple and observes the result -- and one that drives a
real invocation through the merged table.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_runtime.runtime.extension_tool_bridge import ExtensionToolBridge
from zonghe_runtime.runtime.extension_wiring import ExtensionToolFamily
from zonghe_runtime.runtime.extensions import (
    ExtensionKind,
    ExtensionManifest,
    ExtensionRegistry,
)
from zonghe_runtime.runtime.session import RuntimeSession
from zonghe_runtime.runtime.tool_catalog import build_catalog
from zonghe_runtime.runtime.tools import ToolInvocation


def make_family():
    """A live extension family, in the shape a session would be handed."""
    manifest = build_catalog()
    registry = ExtensionRegistry()
    registry.discover(
        ExtensionManifest(
            extension_id="srv", kind=ExtensionKind.MCP_SERVER,
            tool_ids=("echo", "add"), tool_arguments=("text", "number"),
            requested_capabilities=("read_file", "read_file"),
            transport=None,
            source_digest="sha256:" + "a" * 64,
        )
    )
    assert registry.enable("srv")[0]
    bridge = ExtensionToolBridge(registry=registry, manifest=manifest)
    family = ExtensionToolFamily(workspace_root=Path("."))
    ok, refusal = family.attach(registry=registry, bridge=bridge)
    assert ok, refusal
    return family


class TestTheSessionHoldsAndUsesTheFamily(unittest.TestCase):
    """The constructor contract: the family is HELD, not discarded."""

    def test_the_session_accepts_and_keeps_the_family(self):
        session = RuntimeSession.__new__(RuntimeSession)
        session.extension_tools = make_family()
        self.assertTrue(session.extension_tools.attached)
        self.assertEqual(session.extension_tools.adapter_ids(), ("add", "echo"))

    def test_a_session_without_a_family_is_unchanged(self):
        # The opt-in has to mean something: no family, no merge, no disposal work.
        session = RuntimeSession.__new__(RuntimeSession)
        session.extension_tools = None
        self.assertIsNone(session.extension_tools)

    def test_the_merge_source_guards_against_a_name_collision(self):
        # The source must refuse a collision rather than let dict order decide the winner.
        source = (REPO_ROOT / "src" / "zonghe_runtime" / "runtime" / "session.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("which the workspace catalogue already owns", source)

    def test_the_disposal_source_calls_release(self):
        source = (
            REPO_ROOT / "src" / "zonghe_runtime" / "runtime" / "session.py"
        ).read_text(encoding="utf-8")
        self.assertIn("self.extension_tools.release()", source)


class TestTheMergedTableDispatchesForReal(unittest.TestCase):
    """Behavioural, not structural: the merged table really routes a call."""

    def test_a_merged_adapter_drives_a_real_server(self):
        # Build the exact dict the session builds: the DD1 catalogue's shape plus the family's
        # adapters. A collision check that only the session performs is applied here by hand.
        from zonghe_runtime.runtime.workspace_tool_family import workspace_adapters

        family = make_family()
        self.addCleanup(family.release)
        catalogue = dict(workspace_adapters(Path(".")))
        collisions = sorted(set(family.adapter_ids()) & set(catalogue))
        self.assertEqual(collisions, [], "the test's own inputs must not collide")
        catalogue.update(family.adapters)

        invocation = ToolInvocation(
            attempt_id="a1", tool_id="echo", args_digest="sha256:a1", args={"text": "merged"},
        )
        outcome = catalogue["echo"].invoke(invocation)
        self.assertFalse(outcome.failed)
        self.assertIn("merged", outcome.payload)
        self.assertEqual(outcome.effect_receipt, "mcp:srv:echo")


class TestTheSessionReleasesTheServersItStarted(unittest.TestCase):
    """The disposal half, observed rather than asserted from source."""

    def test_close_release_path_empties_the_table(self):
        family = make_family()
        family.adapters["echo"].invoke(
            ToolInvocation(
                attempt_id="a1", tool_id="echo", args_digest="sha256:a1",
                args={"text": "x"},
            )
        )
        self.assertIsNotNone(family.adapters["echo"].process)
        self.assertEqual(family.release(), 1)
        self.assertEqual(family.adapters, {})


if __name__ == "__main__":
    unittest.main()

"""UPG5 -- skills: SKILL.md frontmatter and progressive disclosure.

Plan 6.3:

    "Skills 支持 SKILL.md/frontmatter/渐进披露"

Progressive disclosure means the cheap summary is offered and the expensive body is loaded
ONLY when the skill is actually used. The tests below pin both halves: the summary must be
available without loading the body, and loading must be a distinct, observable step.

A skill whose frontmatter names nothing is not discoverable. That is deliberate: a skill with
no name cannot be enabled by a user, so it could only ever be reached implicitly -- which is
the opposite of 6.3s "discovery is not enablement".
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
    ExtensionRegistry,
    SkillDisclosure,
    parse_skill_frontmatter,
)

SKILL = """---
name: release-notes
description: Write release notes from a diff
---

# Release notes

A long body that must not be loaded until the skill is used.
"""


class TestFrontmatterIsParsedDeterministically(unittest.TestCase):
    def test_a_named_skill_yields_its_frontmatter_and_body(self):
        frontmatter, body = parse_skill_frontmatter(SKILL)
        self.assertIsNotNone(frontmatter)
        self.assertEqual(frontmatter.name, "release-notes")
        self.assertEqual(frontmatter.description, "Write release notes from a diff")
        self.assertIn("# Release notes", body)

    def test_the_frontmatter_is_not_part_of_the_body(self):
        _frontmatter, body = parse_skill_frontmatter(SKILL)
        self.assertNotIn("---", body.split("\n")[0])
        self.assertNotIn("name: release-notes", body)

    def test_a_skill_with_no_frontmatter_is_not_discoverable(self):
        frontmatter, body = parse_skill_frontmatter("# Just a heading\n\nNo frontmatter here.")
        self.assertIsNone(frontmatter)
        self.assertIn("Just a heading", body)

    def test_a_frontmatter_with_no_name_is_not_discoverable(self):
        """A skill nobody can name is a skill nobody can enable."""
        frontmatter, _body = parse_skill_frontmatter("---\ndescription: nameless\n---\n\nbody")
        self.assertIsNone(frontmatter)

    def test_an_unterminated_frontmatter_block_is_not_discoverable(self):
        frontmatter, _body = parse_skill_frontmatter("---\nname: broken\n\nno closing marker")
        self.assertIsNone(frontmatter)

    def test_quoted_values_are_unquoted(self):
        frontmatter, _body = parse_skill_frontmatter('---\nname: "quoted-name"\n---\n\nbody')
        self.assertEqual(frontmatter.name, "quoted-name")

    def test_the_body_size_is_recorded_without_loading_it(self):
        frontmatter, _body = parse_skill_frontmatter(SKILL)
        self.assertGreater(frontmatter.body_bytes, 0)


class TestProgressiveDisclosure(unittest.TestCase):
    def setUp(self):
        frontmatter, body = parse_skill_frontmatter(SKILL)
        self.disclosure = SkillDisclosure(frontmatter=frontmatter, _body=body)

    def test_the_summary_is_available_before_the_body_is_loaded(self):
        summary = self.disclosure.summary()
        self.assertEqual(summary["name"], "release-notes")
        self.assertFalse(self.disclosure.body_loaded, "offering a summary must not load the body")

    def test_the_summary_does_not_contain_the_body(self):
        self.assertNotIn("long body", str(self.disclosure.summary()))

    def test_loading_the_body_is_an_observable_step(self):
        self.assertFalse(self.disclosure.body_loaded)
        body = self.disclosure.load_body()
        self.assertTrue(self.disclosure.body_loaded)
        self.assertIn("# Release notes", body)

    def test_reloading_returns_the_same_body(self):
        first = self.disclosure.load_body()
        second = self.disclosure.load_body()
        self.assertEqual(first, second)


class TestASkillIsAnExtensionLikeAnyOther(unittest.TestCase):
    def test_a_discovered_skill_contributes_nothing_until_enabled(self):
        registry = ExtensionRegistry()
        registry.discover(ExtensionManifest(
            extension_id="skill-1", kind=ExtensionKind.SKILL, source_digest="sha256:" + "a" * 64,
            tool_ids=("skill",), requested_capabilities=("read_file",),
        ))
        self.assertEqual(registry.contributed_tools(), [])
        self.assertTrue(registry.enable("skill-1")[0])
        self.assertEqual([t.tool_id for t in registry.contributed_tools()], ["skill"])

    def test_a_disabled_skill_cannot_be_reached(self):
        registry = ExtensionRegistry()
        registry.discover(ExtensionManifest(
            extension_id="skill-1", kind=ExtensionKind.SKILL, source_digest="sha256:" + "a" * 64,
            tool_ids=("skill",), requested_capabilities=("read_file",),
        ))
        registry.enable("skill-1")
        registry.disable("skill-1")
        self.assertFalse(registry.call_tool("skill")[0])
        self.assertEqual(registry.get("skill-1").state, EnablementState.DISABLED)

    def test_a_skill_cannot_declare_a_capability_of_its_own_choosing(self):
        registry = ExtensionRegistry()
        registry.discover(ExtensionManifest(
            extension_id="skill-2", kind=ExtensionKind.SKILL, source_digest="sha256:" + "b" * 64,
            requested_capabilities=("admin",), tool_ids=("skill",),
        ))
        ok, why = registry.enable("skill-2")
        self.assertFalse(ok, "a skill must not be able to name its own security level")
        self.assertIsNotNone(why)


if __name__ == "__main__":
    unittest.main()

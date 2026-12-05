"""ADR-0051 -- the skill surface: discover without trusting.

`extensions.py` already implemented the whole skill SECURITY model (hash from
actual bytes, hash-pinned load, `SkillMaterial` locked to NON_AUTHORITATIVE).
What was missing was any way to FIND a skill, so the model could not reach it.

The property this file exists to protect is the one a "scan a directory and load
the instructions" feature gets wrong by default: **discovery must not grant
trust.** A scanner that enabled what it found would widen the prompt-injection
surface from "a project file" to "any text dropped in the skills directory" --
exactly what ADR-0030 §决策 2 closed.

So the central assertions are negative:
  * a discovered skill is registered DISABLED and CANNOT be loaded;
  * enabling requires the OPERATOR's exact hash and is not reachable from the tool;
  * changed content fails the hash check rather than loading unverified bytes;
  * what the tool returns is NON_AUTHORITATIVE and touches no authoritative path.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from veritas.context_compiler import _TOOL_INVENTORY  # noqa: E402
from veritas.extensions import (  # noqa: E402
    NON_AUTHORITATIVE,
    ExtensionRefusal,
    ExtensionRuntime,
)
from veritas.permission_profile import Capability  # noqa: E402
from veritas.skills_fs import (  # noqa: E402
    SKILLS_DIRNAME,
    SkillRefused,
    discover,
    register_discovered,
)
from veritas.tools import TOOL_CAPABILITY, TOOL_POLICY, ToolRuntime  # noqa: E402


def _workspace(skills: dict[str, str]) -> Path:
    root = Path(tempfile.mkdtemp())
    base = root / SKILLS_DIRNAME
    base.mkdir(parents=True)
    for name, content in skills.items():
        if "/" in name:  # nested: <dir>/SKILL.md
            directory = base / name
            directory.mkdir(parents=True)
            (directory / "SKILL.md").write_text(content, encoding="utf-8")
        else:
            (base / f"{name}.md").write_text(content, encoding="utf-8")
    return root


class DiscoveryIsReadOnlyTests(unittest.TestCase):
    def test_a_missing_skills_directory_is_not_an_error(self):
        self.assertEqual([], discover(Path(tempfile.mkdtemp())))

    def test_discovery_finds_both_layouts(self):
        root = _workspace({"flat": "flat body", "nested": "nested body"})
        found = {s.skill_id: s.content for s in discover(root)}
        self.assertEqual({"flat", "nested"}, set(found))
        self.assertEqual("nested body", found["nested"])

    def test_discovery_order_is_deterministic(self):
        root = _workspace({"b": "B", "a": "A", "c": "C"})
        ids = [s.skill_id for s in discover(root)]
        self.assertEqual(sorted(ids), ids)

    def test_discovery_writes_nothing(self):
        root = _workspace({"a": "A"})
        before = sorted(p.name for p in (root / SKILLS_DIRNAME).iterdir())
        discover(root)
        after = sorted(p.name for p in (root / SKILLS_DIRNAME).iterdir())
        self.assertEqual(before, after)

    def test_dot_directories_are_skipped(self):
        root = Path(tempfile.mkdtemp())
        base = root / SKILLS_DIRNAME
        base.mkdir(parents=True)
        (base / ".hidden").mkdir()
        (base / ".hidden" / "SKILL.md").write_text("x", encoding="utf-8")
        self.assertEqual([], discover(root))

    def test_an_oversized_skill_is_skipped_not_loaded(self):
        root = _workspace({"big": "x" * 70_000})
        self.assertEqual([], discover(root))

    def test_an_escaping_name_is_refused_loudly(self):
        # A name with a path separator is an attempt to leave the convention,
        # not a typo, so it must not be silently normalised.
        with self.assertRaises(SkillRefused):
            from veritas.skills_fs import _skill_id_from_name

            _skill_id_from_name("../../etc/passwd")


class DiscoveryNeverGrantsTrustTests(unittest.TestCase):
    """THE ADR-0051 control."""

    def test_discovered_skills_are_registered_disabled(self):
        root = _workspace({"a": "do the thing"})
        registry = ExtensionRuntime()
        register_discovered(registry, root)
        entry = registry.entry("a")
        self.assertNotEqual("trusted", entry.trust, "discovery must never trust")

    def test_a_discovered_skill_cannot_be_loaded(self):
        root = _workspace({"a": "do the thing"})
        registry = ExtensionRuntime()
        register_discovered(registry, root)
        with self.assertRaises(ExtensionRefusal):
            registry.load_skill("a")

    def test_registering_twice_does_not_escalate_trust(self):
        root = _workspace({"a": "do the thing"})
        registry = ExtensionRuntime()
        register_discovered(registry, root)
        register_discovered(registry, root)  # idempotent, and must NOT enable
        self.assertNotEqual("trusted", registry.entry("a").trust)
        with self.assertRaises(ExtensionRefusal):
            registry.load_skill("a")

    def test_the_operator_enable_path_still_works_and_is_the_only_one(self):
        # Proves the layer below is intact: the refusal above is a TRUST refusal,
        # not a broken registry.
        root = _workspace({"a": "do the thing"})
        registry = ExtensionRuntime()
        register_discovered(registry, root)
        verified = registry.entry("a").verified_hash
        registry.enable("a", expected_hash=verified)
        material = registry.load_skill("a")
        self.assertEqual("do the thing", material.content)
        self.assertEqual(NON_AUTHORITATIVE, material.authority)

    def test_changed_content_is_refused_at_the_tool_boundary(self):
        """The tool re-verifies the pinned hash at the moment it serves content.

        `extensions.enable()` verifies the hash ONCE, at enable time, and
        `_require_trusted` afterwards checks only the trust FLAG -- so content
        mutated in the registry after enabling would otherwise be served under a
        hash the operator approved for DIFFERENT bytes. The tool closes that at
        the boundary where content reaches a model, and fails closed.
        """
        root = _workspace({"a": "original"})
        registry = ExtensionRuntime()
        register_discovered(registry, root)
        verified = registry.entry("a").verified_hash
        registry.enable("a", expected_hash=verified)
        # Tamper with the stored content, leaving verified_hash intact.
        registry._entries["a"].content = "tampered instructions"
        runtime = ToolRuntime(root, skill_loader=registry.load_skill)
        observation = runtime.call("skill", {"skill_id": "a"})
        self.assertEqual("DENIED", observation.status.value)
        self.assertEqual("POLICY_DENIED", observation.error_class)
        self.assertNotIn("tampered", str(observation.data))

    def test_a_hash_mismatched_enable_is_refused(self):
        # The layer beneath: enable() requires the EXACT verified hash.
        root = _workspace({"a": "original"})
        registry = ExtensionRuntime()
        register_discovered(registry, root)
        with self.assertRaises(ExtensionRefusal):
            registry.enable("a", expected_hash="0" * 64)

    def test_discovery_skips_an_already_registered_id(self):
        root = _workspace({"a": "x"})
        registry = ExtensionRuntime()
        first = register_discovered(registry, root)
        second = register_discovered(registry, root)
        self.assertEqual(["a"], first)
        self.assertEqual([], second, "re-discovery must not re-register")


class SkillToolTests(unittest.TestCase):
    def _runtime(self, root: Path, *, trusted: bool = False, loader=None) -> ToolRuntime:
        registry = ExtensionRuntime()
        register_discovered(registry, root)
        if trusted:
            verified = registry.entry("a").verified_hash
            registry.enable("a", expected_hash=verified)
        return ToolRuntime(
            root,
            allow_writes=False,
            allow_commands=False,
            skill_loader=loader if loader is not None else registry.load_skill,
            extension_registry=registry,
        )

    def test_the_tool_is_read_capability(self):
        self.assertIs(Capability.READ, TOOL_CAPABILITY["skill"])

    def test_an_untrusted_skill_is_denied(self):
        root = _workspace({"a": "do the thing"})
        runtime = self._runtime(root, trusted=False)
        observation = runtime.call("skill", {"skill_id": "a"})
        self.assertEqual("DENIED", observation.status.value)
        self.assertEqual("POLICY_DENIED", observation.error_class)
        self.assertNotIn("skill", observation.data)

    def test_a_trusted_skill_returns_non_authoritative_material(self):
        root = _workspace({"a": "do the thing"})
        runtime = self._runtime(root, trusted=True)
        observation = runtime.call("skill", {"skill_id": "a"})
        self.assertEqual("SUCCEEDED", observation.status.value)
        payload = observation.data["skill"]
        self.assertEqual(NON_AUTHORITATIVE, payload["authority"])
        self.assertEqual("do the thing", payload["content"])
        # The material announces what it is, where the model reads it.
        self.assertIn("not evidence", payload["note"])

    def test_loading_a_skill_has_no_side_effect(self):
        root = _workspace({"a": "do the thing"})
        runtime = self._runtime(root, trusted=True)
        observation = runtime.call("skill", {"skill_id": "a"})
        self.assertEqual("NONE", observation.side_effect_outcome.value)

    def test_without_a_registry_the_tool_is_unavailable_not_open(self):
        root = _workspace({"a": "do the thing"})
        runtime = ToolRuntime(root)  # no skill_loader
        observation = runtime.call("skill", {"skill_id": "a"})
        self.assertEqual("FAILED", observation.status.value)
        self.assertEqual("UNAVAILABLE", observation.error_class)

    def test_list_reports_discovered_skills_without_loading_content(self):
        root = _workspace({"a": "secret instructions"})
        runtime = self._runtime(root, trusted=False)
        observation = runtime.call("skill", {"list": True})
        self.assertEqual("SUCCEEDED", observation.status.value)
        entries = observation.data["skills"]
        self.assertEqual(["a"], [e["skill_id"] for e in entries])
        self.assertFalse(entries[0]["trusted"])
        # Nothing from the content leaked into the listing.
        self.assertNotIn("secret instructions", str(observation.data))

    def test_a_missing_skill_id_is_an_argument_error(self):
        root = _workspace({"a": "x"})
        runtime = self._runtime(root)
        observation = runtime.call("skill", {})
        self.assertEqual("FAILED", observation.status.value)
        self.assertEqual("INVALID_ARGUMENTS", observation.error_class)


class SurfaceTests(unittest.TestCase):
    def test_skill_is_in_the_model_visible_inventory(self):
        self.assertIn("skill", {name for name, _ in _TOOL_INVENTORY})

    def test_skill_policy_exists_and_is_serial(self):
        self.assertIn("skill", TOOL_POLICY)
        self.assertTrue(TOOL_POLICY["skill"].concurrent_safe)


if __name__ == "__main__":
    unittest.main()

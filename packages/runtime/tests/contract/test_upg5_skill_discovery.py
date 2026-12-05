"""UPG5 -- skill DISCOVERY: the other half of progressive disclosure.

Plan section 6.3 asks Skills to support progressive disclosure. The existing SkillAdapter answers
a request for a named skill's BODY; nothing ever scanned a tree, so the catalogue was empty by
construction and a caller could not be told what existed. That was the named gap.

Two bugs in my own first version were caught here rather than in production:

1. The depth bound was measured from the WORKSPACE root instead of below each skills root, so a
   skill under a longer-named root was silently skipped -- and a silently skipped skill is exactly
   what a discovery module must never do.
2. A name clash was reported with the NO_NAME reason, which sends a reader to fix the frontmatter
   when the real problem is two skills sharing a name.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_runtime.runtime.skill_discovery import (
    MAX_DEPTH,
    SKILL_ROOTS,
    SkillRefusal,
    discover_skills,
)


def write_skill(root, relative, body):
    """One SKILL.md on disk, in the shape the scan walks."""
    target = root / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    # newline is pinned so a byte count does not depend on the platform's line-ending policy:
    # the catalogue reports a size, and a size that varies by OS would be a lie about content.
    target.write_text(body, encoding="utf-8", newline="\n")


def fm(name, description = None, body = None):
    """A frontmatter block. description=None omits the line; body=None omits the body."""
    lines = ['---']
    lines.append('name: ' + name)
    if description:
        lines.append('description: ' + description)
    lines.append('---')
    if body is not None:
        lines.append(body)
    return "\n".join(lines) + "\n"


class TestDiscoveryOffersSummaries(unittest.TestCase):
    """Progressive disclosure, measured at the catalogue surface."""

    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.root = Path(holder.name)
        self.addCleanup(holder.cleanup)

    def test_a_named_skill_is_discovered_with_its_summary(self):
        write_skill(self.root, "skills/alpha/SKILL.md", fm("alpha", "the first skill", "# Alpha"))
        catalogue = discover_skills(self.root)
        self.assertEqual(catalogue.names(), ("alpha",))
        summary = catalogue.by_name("alpha").summary()
        self.assertEqual(summary["description"], "the first skill")
        self.assertEqual(summary["path"], "skills/alpha/SKILL.md")

    def test_the_summary_carries_no_body(self):
        # The whole point of progressive disclosure: the catalogue answers a question that only
        # needs names without reading bodies to do it. Asserted on the serialised form, so a
        # future field named body cannot quietly reintroduce it.
        write_skill(self.root, "skills/alpha/SKILL.md", fm("alpha", None, "SECRET BODY CONTENT"))
        summary = discover_skills(self.root).by_name("alpha").summary()
        self.assertNotIn("SECRET BODY CONTENT", repr(summary))

    def test_the_body_size_is_reported_so_a_consumer_can_decide(self):
        write_skill(self.root, "skills/alpha/SKILL.md", fm("alpha", None, "12345"))
        skill = discover_skills(self.root).by_name("alpha")
        self.assertEqual(skill.body_bytes, len("12345\n".encode("utf-8")))

    def test_a_skill_in_each_declared_root_is_found(self):
        # The depth bound is measured BELOW each root, so a skill under the longest-named root
        # is not skipped for reasons that have nothing to do with the skill.
        write_skill(self.root, "skills/alpha/SKILL.md", fm("alpha"))
        write_skill(self.root, ".agents/skills/beta/SKILL.md", fm("beta"))
        write_skill(self.root, ".claude/skills/gamma/SKILL.md", fm("gamma"))
        self.assertEqual(
            discover_skills(self.root).names(), ("alpha", "beta", "gamma")
        )

    def test_discovery_is_deterministic(self):
        for index in range(3):
            write_skill(
                self.root, "skills/skill%d/SKILL.md" % index,
                fm("skill%d" % index),
            )
        self.assertEqual(
            discover_skills(self.root).facts(), discover_skills(self.root).facts()
        )

    def test_an_empty_workspace_yields_an_empty_catalogue_and_no_refusals(self):
        # An absent skills directory and an empty one are the SAME fact. Numbering the first as
        # a problem would make every ordinary workspace look broken.
        catalogue = discover_skills(self.root)
        self.assertEqual(catalogue.names(), ())
        self.assertEqual(catalogue.refused, ())
        self.assertEqual(catalogue.scanned_roots, ())


class TestARefusalIsNamedForWhatItIs(unittest.TestCase):
    """Section 6.3 requires a broken tree to be diagnosable, not quiet."""

    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.root = Path(holder.name)
        self.addCleanup(holder.cleanup)

    def refusals(self, catalogue):
        return {r["path"]: r for r in catalogue.refused}

    def test_a_nameless_skill_is_refused_not_skipped(self):
        # A user enables a skill BY NAME, so a skill without one cannot be enabled deliberately.
        # Refusing keeps a broken tree from looking healthy.
        write_skill(self.root, "skills/ghost/SKILL.md", "# no frontmatter here")
        catalogue = discover_skills(self.root)
        self.assertEqual(catalogue.names(), ())
        recorded = self.refusals(catalogue)["skills/ghost/SKILL.md"]
        self.assertIs(recorded["refusal"], SkillRefusal.NO_NAME.value)

    def test_an_oversized_skill_is_refused_not_truncated(self):
        # The catalogue reports a body size, so a lie about the size would be worse than a
        # refusal the operator can see.
        write_skill(self.root, "skills/huge/SKILL.md", fm("huge", None, "x" * 70000))
        catalogue = discover_skills(self.root)
        recorded = self.refusals(catalogue)["skills/huge/SKILL.md"]
        self.assertIs(recorded["refusal"], SkillRefusal.TOO_LARGE.value)
        self.assertIn("exceeds", recorded["detail"])

    def test_a_name_clash_is_refused_with_its_own_reason(self):
        # Two skills with one name is a conflict, not a merge: a caller that asked for that
        # name could not tell which it would get. Both are recorded, neither is dropped.
        write_skill(
            self.root, "skills/alpha/SKILL.md", fm("alpha"),
        )
        write_skill(
            self.root, ".claude/skills/alpha/SKILL.md", fm("alpha"),
        )
        catalogue = discover_skills(self.root)
        self.assertEqual(catalogue.names(), ("alpha",))
        recorded = self.refusals(catalogue)
        clash = recorded["skills/alpha/SKILL.md"]
        self.assertIs(clash["refusal"], SkillRefusal.NAME_CLASH.value)
        self.assertIn(".claude", clash["detail"], "the refusal names the other holder")

    def test_the_depth_bound_is_measured_below_each_root(self):
        # This is the bug the first version shipped: measuring from the WORKSPACE root made the
        # bound depend on the root name's length, so a skill under .claude/skills was silently
        # skipped while the same tree under skills/ was found.
        # MAX_DEPTH allows three parts below the root, so a path of exactly that shape is in
        # bounds and must be found; the bug this pins is a bound measured from the WORKSPACE
        # root, under which this same path was five parts and silently skipped.
        # "level0/level1/SKILL.md" is three parts below the root: exactly at the bound, so in
        # range. Under the old workspace-relative bound the same file was five parts and was
        # silently skipped -- that is the bug this pins.
        write_skill(
            self.root, ".claude/skills/level0/level1/SKILL.md", fm("deep"),
        )
        catalogue = discover_skills(self.root)
        self.assertEqual(catalogue.names(), ("deep",))

    def test_an_oversized_file_does_not_stop_the_scan(self):
        # One bad file must not hide the good ones: the refusal is per-skill.
        write_skill(self.root, "skills/huge/SKILL.md", fm("huge", None, "x" * 70000))
        write_skill(self.root, "skills/good/SKILL.md", fm("good"))
        catalogue = discover_skills(self.root)
        self.assertEqual(catalogue.names(), ("good",))
        self.assertEqual(len(catalogue.refused), 1)


class TestTheDiscoveryHalfAgreesWithTheReadHalf(unittest.TestCase):
    """Section 5.1: two lists of the same fact is the drift it warns about, one layer up."""

    def test_the_roots_are_the_same_list_the_adapter_uses(self):
        from zonghe_runtime.runtime.tool_adapters import SKILL_ROOTS as ADAPTER_ROOTS

        self.assertEqual(SKILL_ROOTS, ADAPTER_ROOTS)

    def test_a_discovered_skill_is_readable_by_name_through_the_adapter_contract(self):
        # Discovery offering a name that the read half cannot resolve would be a catalogue
        # advertising skills that do not exist. The adapter resolves "<name>/<name>.md" or
        # "<name>/SKILL.md" under the same roots, so the discovered file must be one of those.
        holder = tempfile.TemporaryDirectory()
        root = Path(holder.name)
        self.addCleanup(holder.cleanup)
        write_skill(root, "skills/alpha/SKILL.md", fm("alpha", None, "the body"))
        catalogue = discover_skills(root)
        self.assertEqual(catalogue.names(), ("alpha",))
        # The SKILL.md path is exactly the first candidate the adapter tries.
        self.assertEqual(catalogue.by_name("alpha").path, "skills/alpha/SKILL.md")


if __name__ == "__main__":
    unittest.main()

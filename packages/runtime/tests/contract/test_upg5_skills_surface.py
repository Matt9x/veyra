"""UPG5 -- the skills surface reaches the facade: discovery has a production caller.

The discovery round built the catalogue and noted honestly that nothing constructed it. This is
the caller: the facade discovers at start() and answers a skills query, and the query is honest
about its three states -- no run, looked and found, looked and could not read -- because
collapsing any two of them is how a UI shows a blank as a success.

Section 6.3 also requires that a REFUSED skill be visible: a skill tree whose SKILL.md names
nothing must surface that refusal rather than looking like an empty workspace, which is why the
facts carry the refusal list and the tests assert on it.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from zonghe_runtime.desktop.skill_catalogue import empty_skill_facts, workspace_skill_facts


def write_skill(root, relative, body):
    """One SKILL.md on disk, pinned to LF so counts are not platform-dependent."""
    target = root / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(body, encoding="utf-8", newline="\n")


class TestTheFactsCarryTheCatalogue(unittest.TestCase):

    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.root = Path(holder.name)
        self.addCleanup(holder.cleanup)

    def test_facts_available_true_with_the_discovered_names(self):
        write_skill(self.root, "skills/alpha/SKILL.md", "---\nname: alpha\ndescription: first\n---\nbody\n")
        facts = workspace_skill_facts(self.root)
        self.assertTrue(facts["available"])
        self.assertEqual(facts["names"], ["alpha"])
        self.assertEqual(facts["count"], 1)

    def test_facts_carry_the_refusals_so_a_broken_tree_is_visible(self):
        # Section 6.3: a bad manifest is diagnosable. A tree with one unreadable skill must show
        # that refusal, not render as a workspace with no skills.
        write_skill(self.root, "skills/ghost/SKILL.md", "# no name here")
        write_skill(self.root, "skills/alpha/SKILL.md", "---\nname: alpha\n---\nbody\n")
        facts = workspace_skill_facts(self.root)
        self.assertEqual(facts["names"], ["alpha"])
        self.assertEqual(facts["refused"][0]["refusal"], "NO_NAME")

    def test_the_summaries_do_not_carry_bodies(self):
        write_skill(self.root, "skills/alpha/SKILL.md", "---\nname: alpha\n---\nSECRET BODY\n")
        self.assertNotIn("SECRET BODY", repr(workspace_skill_facts(self.root)["summaries"]))

    def test_an_empty_workspace_is_empty_not_unavailable(self):
        # "there are none" and "we could not look" are different facts; the first is available.
        facts = workspace_skill_facts(self.root)
        self.assertTrue(facts["available"])
        self.assertEqual(facts["names"], [])

    def test_empty_facts_name_their_reason(self):
        facts = empty_skill_facts("the workspace could not be read")
        self.assertFalse(facts["available"])
        self.assertIn("could not be read", facts["reason"])
        self.assertEqual(facts["count"], 0)


class TestTheFacadeAnswersTheSkillsQuery(unittest.TestCase):
    """The facade-level contract: three states, each distinguishable."""

    def test_the_source_discovers_at_start_and_answers_a_query(self):
        # Structural, and deliberately not the whole answer: the behavioural test below drives
        # the real method.
        source = (REPO_ROOT / "src" / "zonghe_runtime" / "desktop" / "facade.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("workspace_skill_facts", source)
        self.assertIn("def skills(self)", source)

    def test_a_facade_without_a_run_names_that_state(self):
        from zonghe_runtime.desktop.facade import IntegratedDesktopFacade

        facade = IntegratedDesktopFacade(core_root=Path("."))
        facts = facade.skills()
        self.assertFalse(facts["available"])
        self.assertIn("no run is active", facts["reason"])
        self.assertEqual(facts["count"], 0)


if __name__ == "__main__":
    unittest.main()

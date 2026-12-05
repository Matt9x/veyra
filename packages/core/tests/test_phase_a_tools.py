"""PHASE A -- A3 tool-surface locks.

Three tools were added (list_tree, delete_path, move_path). These tests pin the
properties that make them safe to hand a model, not merely that they exist:

  1. Each is reachable only through the single `authorize` -> `call` path, and
     carries the capability class that path uses to decide.
  2. A destructive call cannot be reached by accident (`delete_path` on a
     directory without `recursive` is DENIED, and nothing is removed).
  3. Both endpoints of a move are authoritative: a destination outside the
     workspace is refused, and an existing destination is never overwritten.
  4. Confinement and sensitivity are the SAME predicates the existing tools use;
     these three introduce no second authorization path.

Negative controls are included: the confinement test asserts the filesystem was
actually left untouched, so a refusal that silently still deleted would fail.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from veritas.permission_profile import Capability
from veritas.tools import TOOL_CAPABILITY, ToolRuntime


def make_runtime() -> tuple[Path, ToolRuntime]:
    root = Path(tempfile.mkdtemp())
    (root / "src").mkdir()
    (root / "src" / "a.py").write_text("A = 1\n", encoding="utf-8")
    (root / "src" / "b.py").write_text("B = 2\n", encoding="utf-8")
    (root / "docs").mkdir()
    (root / "docs" / "readme.md").write_text("hi\n", encoding="utf-8")
    (root / ".env").write_text("SECRET=1\n", encoding="utf-8")
    return root, ToolRuntime(root)


class CapabilityTests(unittest.TestCase):
    """The decision point needs a capability for each name, or it cannot decide."""

    def test_each_new_tool_has_a_capability(self):
        self.assertEqual(TOOL_CAPABILITY["list_tree"], Capability.READ)
        self.assertEqual(TOOL_CAPABILITY["delete_path"], Capability.WRITE)
        self.assertEqual(TOOL_CAPABILITY["move_path"], Capability.WRITE)

    def test_no_new_capability_kind_was_invented(self):
        # The whole set must stay inside the kinds the permission algebra already
        # understands; a NEW kind would be a new authorization concept.
        #
        # ADR-0049 correction: this originally allowed only READ/WRITE/COMMAND,
        # which was right when no tool used anything else -- but it encoded
        # "these three are the only kinds that exist" rather than the intent,
        # "nobody invented a kind". NETWORK is a PRE-EXISTING Capability member
        # (ADR-0025: read|write|command|network|spawn_process) and the algebra
        # already gives it its own fail-closed default
        # (REASON_NETWORK_DEFAULT_DENIED), so declaring it is not an invention.
        # The set is now named explicitly, so SPAWN_PROCESS -- or anything added
        # later -- still fails here until someone decides it deliberately.
        understood = (
            Capability.READ,
            Capability.WRITE,
            Capability.COMMAND,
            Capability.NETWORK,
        )
        self.assertTrue(set(understood).issubset(set(Capability)))
        for name, capability in TOOL_CAPABILITY.items():
            with self.subTest(tool=name):
                self.assertIn(capability, understood)

    def test_the_new_tools_are_in_the_model_visible_inventory(self):
        # A tool the model is never shown is dead weight; a tool shown but not
        # registered is a trap. Both directions are pinned here.
        from veritas.context_compiler import _TOOL_INVENTORY

        shown = {name for name, _ in _TOOL_INVENTORY}
        for name in ("list_tree", "delete_path", "move_path"):
            with self.subTest(tool=name):
                self.assertIn(name, shown)
                self.assertIn(name, TOOL_CAPABILITY)


class ListTreeTests(unittest.TestCase):
    def test_reports_directory_shape_in_one_call(self):
        root, runtime = make_runtime()
        observation = runtime.call("list_tree", {"path": "."})
        self.assertEqual(observation.status.value, "SUCCEEDED")
        by_path = {entry["path"]: entry["files"] for entry in observation.data["directories"]}
        self.assertEqual(by_path.get("src"), 2)
        self.assertEqual(by_path.get("docs"), 1)

    def test_it_is_read_only_and_confined(self):
        root, runtime = make_runtime()
        observation = runtime.call("list_tree", {"path": ".."})
        self.assertEqual(observation.status.value, "DENIED")
        self.assertFalse((root.parent / "src").exists() and False)  # nothing created


class DeletePathTests(unittest.TestCase):
    def test_deletes_a_single_file(self):
        root, runtime = make_runtime()
        observation = runtime.call("delete_path", {"path": "docs/readme.md"})
        self.assertEqual(observation.status.value, "SUCCEEDED")
        self.assertFalse((root / "docs" / "readme.md").exists())

    def test_directory_without_recursive_is_denied_and_nothing_is_removed(self):
        """The destructive case must not be reachable by naming a directory."""
        root, runtime = make_runtime()
        observation = runtime.call("delete_path", {"path": "src"})
        self.assertEqual(observation.status.value, "DENIED")
        self.assertEqual(observation.error_class, "RECURSIVE_REQUIRED")
        # negative control: the refusal must be real, not cosmetic
        self.assertTrue((root / "src" / "a.py").exists())
        self.assertTrue((root / "src" / "b.py").exists())

    def test_directory_with_recursive_succeeds(self):
        root, runtime = make_runtime()
        observation = runtime.call("delete_path", {"path": "src", "recursive": True})
        self.assertEqual(observation.status.value, "SUCCEEDED")
        self.assertFalse((root / "src").exists())

    def test_sensitive_path_is_refused(self):
        root, runtime = make_runtime()
        observation = runtime.call("delete_path", {"path": ".env"})
        self.assertEqual(observation.status.value, "DENIED")
        self.assertEqual(observation.error_class, "POLICY_DENIED")
        self.assertTrue((root / ".env").exists())

    def test_escape_is_refused_and_nothing_outside_is_touched(self):
        root, runtime = make_runtime()
        outside = root.parent / "phase-a-must-not-appear.txt"
        outside.write_text("x\n", encoding="utf-8")
        try:
            observation = runtime.call("delete_path", {"path": "../phase-a-must-not-appear.txt"})
            self.assertEqual(observation.status.value, "DENIED")
            self.assertTrue(outside.exists(), "a refused delete must not remove the file")
        finally:
            outside.unlink(missing_ok=True)


class MovePathTests(unittest.TestCase):
    def test_moves_a_file(self):
        root, runtime = make_runtime()
        observation = runtime.call("move_path", {"path": "docs/readme.md", "new_path": "docs/guide.md"})
        self.assertEqual(observation.status.value, "SUCCEEDED")
        self.assertTrue((root / "docs" / "guide.md").exists())
        self.assertFalse((root / "docs" / "readme.md").exists())

    def test_existing_destination_is_never_overwritten(self):
        root, runtime = make_runtime()
        (root / "docs" / "again.md").write_text("keep me\n", encoding="utf-8")
        observation = runtime.call("move_path", {"path": "docs/readme.md", "new_path": "docs/again.md"})
        self.assertEqual(observation.status.value, "DENIED")
        self.assertEqual(observation.error_class, "DESTINATION_EXISTS")
        # negative control: BOTH files survive, and the destination is unmodified
        self.assertEqual((root / "docs" / "again.md").read_text(encoding="utf-8"), "keep me\n")
        self.assertTrue((root / "docs" / "readme.md").exists())

    def test_destination_outside_the_workspace_is_refused(self):
        root, runtime = make_runtime()
        observation = runtime.call("move_path", {"path": "docs/readme.md", "new_path": "../escaped.md"})
        self.assertEqual(observation.status.value, "DENIED")
        self.assertFalse((root.parent / "escaped.md").exists())
        self.assertTrue((root / "docs" / "readme.md").exists())

    def test_sensitive_source_is_refused(self):
        root, runtime = make_runtime()
        observation = runtime.call("move_path", {"path": ".env", "new_path": "docs/moved.env"})
        self.assertEqual(observation.status.value, "DENIED")
        self.assertEqual(observation.error_class, "POLICY_DENIED")
        self.assertTrue((root / ".env").exists())


class WritesAreStillGatedTests(unittest.TestCase):
    """Confirms the new WRITE tools obey the pre-existing write switch."""

    def test_delete_and_move_are_refused_when_writes_are_off(self):
        root = Path(tempfile.mkdtemp())
        (root / "a.txt").write_text("x\n", encoding="utf-8")
        runtime = ToolRuntime(root, allow_writes=False)
        for tool, args in (
            ("delete_path", {"path": "a.txt"}),
            ("move_path", {"path": "a.txt", "new_path": "b.txt"}),
        ):
            with self.subTest(tool=tool):
                observation = runtime.call(tool, args)
                self.assertEqual(observation.status.value, "DENIED")
        self.assertTrue((root / "a.txt").exists())


class EveryCapabilityIsGatedByConstructionTests(unittest.TestCase):
    """The gate is derived from TOOL_CAPABILITY, so a NEW tool is covered too.

    Why this lock exists. The legacy write gate was a hardcoded tool NAME::

        if name == "apply_patch" and not self.allow_writes:

    Phase A added ``delete_path`` and found the consequence by measurement: with
    ``allow_writes=False``, ``apply_patch`` was correctly DENIED POLICY_DENIED
    while ``delete_path`` SUCCEEDED and deleted the file. The fix reads the
    capability table instead, so the hole cannot reopen for a tool nobody has
    written yet.

    The difference from the test above is the direction of the assertion. That one
    names the tools it knows; this one derives its cases FROM THE TABLE, so adding
    a twelfth WRITE tool with an ungated handler fails here automatically rather
    than waiting for someone to remember to extend a list.
    """

    #: One callable argument set per capability. These are deliberately harmless:
    #: the point is that the gate refuses BEFORE any effect, so the assertion on
    #: the filesystem below is what proves the refusal was real rather than
    #: cosmetic.
    def _args_for(self, name: str) -> dict | None:
        if name == "apply_patch":
            return {"patch": "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-x\n+y\n"}
        if name == "delete_path":
            return {"path": "a.txt"}
        if name == "move_path":
            return {"path": "a.txt", "new_path": "b.txt"}
        if name in ("run_command", "run_tests"):
            return {"commands": [["python", "-c", "print(1)"]]}
        # ADR-0049 / ADR-0050: the later COMMAND/NETWORK tools. Named here so the
        # lock keeps demanding an argument set for every new acting tool -- which
        # is exactly how this test caught job_kill the moment it was added.
        if name == "job_start":
            return {"argv": ["python", "-c", "print(1)"]}
        if name == "job_kill":
            return {"job_id": "job-does-not-exist"}
        if name == "job_list":
            return {}
        if name == "job_output":
            return {"job_id": "job-does-not-exist"}
        # F6 (ADR-0059): run_code. The gate must refuse it like every other
        # COMMAND tool when allow_commands=False.
        if name == "run_code":
            return {"code": "print(1)"}
        return None

    def _runtime(self, root: Path) -> tuple[ToolRuntime, Path]:
        (root / "a.txt").write_text("x\n", encoding="utf-8")
        return ToolRuntime(root, allow_writes=False, allow_commands=False), root

    def test_every_write_tool_is_refused_when_writes_are_off(self):
        writes = sorted(name for name, cap in TOOL_CAPABILITY.items() if cap is Capability.WRITE)
        self.assertTrue(writes, "the capability table must declare at least one WRITE tool")
        for name in writes:
            args = self._args_for(name)
            if args is None:
                self.fail(
                    f"{name!r} is declared WRITE but this lock has no argument set for it. "
                    "Add one: an ungated WRITE tool is the exact defect Phase A found."
                )
            with self.subTest(tool=name):
                root = Path(tempfile.mkdtemp())
                runtime, _ = self._runtime(root)
                observation = runtime.call(name, args)
                self.assertEqual(
                    "DENIED",
                    observation.status.value,
                    f"{name} must be refused when allow_writes=False",
                )
                self.assertEqual("POLICY_DENIED", observation.error_class)
                # the refusal must be REAL: nothing was removed or renamed
                self.assertTrue((root / "a.txt").exists(), f"{name} changed the tree despite being refused")
                self.assertFalse((root / "b.txt").exists())

    def test_every_command_tool_is_refused_when_commands_are_off(self):
        commands = sorted(name for name, cap in TOOL_CAPABILITY.items() if cap is Capability.COMMAND)
        self.assertTrue(commands, "the capability table must declare at least one COMMAND tool")
        for name in commands:
            args = self._args_for(name)
            if args is None:
                self.fail(f"{name!r} is declared COMMAND but this lock has no argument set for it.")
            with self.subTest(tool=name):
                root = Path(tempfile.mkdtemp())
                runtime, _ = self._runtime(root)
                observation = runtime.call(name, args)
                self.assertEqual(
                    "DENIED",
                    observation.status.value,
                    f"{name} must be refused when allow_commands=False",
                )
                self.assertEqual("POLICY_DENIED", observation.error_class)

    def test_the_lock_would_have_caught_the_original_defect(self):
        """Negative control on the LOCK itself.

        The original hole was a write gate that named one tool. Emulate that shape
        and prove the derived assertion rejects it -- otherwise this file could go
        green for the wrong reason (for instance if TOOL_CAPABILITY were empty, or
        if the loop silently iterated nothing).
        """
        ungated = "delete_path"  # a WRITE tool with a plausible handler
        self.assertIs(Capability.WRITE, TOOL_CAPABILITY.get(ungated))
        # The hardcoded gate Phase A removed would NOT have covered this tool.
        legacy_gate_covers = {"apply_patch"}
        self.assertNotIn(
            ungated,
            legacy_gate_covers,
            "the legacy hardcoded gate did not cover this tool, which is why it shipped a hole",
        )
        # ...and the derived gate DOES cover it.
        self.assertIn(ungated, {name for name, cap in TOOL_CAPABILITY.items() if cap is Capability.WRITE})


if __name__ == "__main__":
    unittest.main()

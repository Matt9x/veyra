"""PC-06: the actor must see the runtime's apply_patch vocabulary.

The runtime already owns the edit semantics. These tests pin the
representation-only repair: the provider-facing contract must enumerate the
canonical runtime operations and the fields needed to form each valid call.
"""

from __future__ import annotations

import ast
import hashlib
import inspect
import re
import tempfile
import textwrap
import unittest
from pathlib import Path

from veritas import prerequisites
from veritas.contracts import ObservationStatus
from veritas.provider import OpenAICompatibleProvider
from veritas.tools import ToolRuntime


REQUIRED_FIELDS = {
    "create": ("op", "path", "content"),
    "update": ("op", "path", "expected_hash", "old_lines", "new_lines"),
    "delete": ("op", "path", "expected_hash"),
    "rename": ("op", "path", "expected_hash", "new_path"),
}


def runtime_supported_operations() -> set[str]:
    """Load the canonical operation branches from ToolRuntime mechanically."""
    source = textwrap.dedent(inspect.getsource(ToolRuntime._apply_patch))
    tree = ast.parse(source)
    operations: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Compare) or len(node.ops) != 1 or not isinstance(node.ops[0], ast.Eq):
            continue
        if not isinstance(node.left, ast.Name) or node.left.id != "op":
            continue
        if len(node.comparators) == 1 and isinstance(node.comparators[0], ast.Constant) and isinstance(node.comparators[0].value, str):
            operations.add(node.comparators[0].value)
    return operations


def canonical_operations_from_contract(text: str) -> set[str]:
    match = re.search(r"Canonical `op` values: (?P<values>.+?)\.", text)
    if match is None:
        return set()
    return set(re.findall(r"`([a-z_]+)`", match.group("values")))


def operation_line(text: str, operation: str) -> str:
    prefix = f"- `{operation}`:"
    for line in text.splitlines():
        if line.startswith(prefix):
            return line
    raise AssertionError(f"missing rendered contract line for {operation}")


class ApplyPatchActorContractTests(unittest.TestCase):
    def test_frozen_pre_pc06_contract_is_incomplete(self):
        pre_pc06 = "For edits use apply_patch with changes containing op, path, expected_hash, old_lines, new_lines."
        self.assertNotEqual(canonical_operations_from_contract(pre_pc06), runtime_supported_operations())

    def test_system_prompt_exposes_exact_runtime_operation_set(self):
        prompt = prerequisites.system_prompt_text()
        self.assertEqual(canonical_operations_from_contract(prompt), runtime_supported_operations())
        self.assertNotIn("prepend", prompt)
        self.assertNotIn("append", prompt)
        self.assertNotIn("insert", prompt)
        self.assertNotIn("move", prompt)

    def test_provider_contract_exposes_exact_runtime_operation_set(self):
        contract = OpenAICompatibleProvider._tool_contract
        self.assertEqual(canonical_operations_from_contract(contract), runtime_supported_operations())

    def test_each_operation_exposes_the_fields_needed_for_a_valid_call(self):
        prompt = prerequisites.system_prompt_text()
        for operation, fields in REQUIRED_FIELDS.items():
            line = operation_line(prompt, operation)
            for field in fields:
                with self.subTest(operation=operation, field=field):
                    self.assertIn(f"`{field}`", line)

    def test_provider_and_system_prompt_render_the_same_operation_block(self):
        prompt = prerequisites.system_prompt_text()
        contract = OpenAICompatibleProvider._tool_contract
        self.assertIn("Canonical `op` values:", prompt)
        self.assertIn("Canonical `op` values:", contract)
        for operation in REQUIRED_FIELDS:
            self.assertIn(operation_line(prompt, operation), contract)


class ApplyPatchRuntimeAlignmentTests(unittest.TestCase):
    def test_valid_canonical_operations_have_expected_disk_effects(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "existing.txt").write_text("before\n", encoding="utf-8")
            runtime = ToolRuntime(root)

            created = runtime.call(
                "apply_patch",
                {"changes": [{"op": "create", "path": "created.txt", "content": "created\n"}]},
            )
            self.assertEqual(created.status, ObservationStatus.SUCCEEDED)
            self.assertEqual((root / "created.txt").read_text(encoding="utf-8"), "created\n")

            current = (root / "existing.txt").read_bytes()
            updated = runtime.call(
                "apply_patch",
                {
                    "changes": [
                        {
                            "op": "update",
                            "path": "existing.txt",
                            "expected_hash": hashlib.sha256(current).hexdigest(),
                            "old_lines": ["before"],
                            "new_lines": ["after"],
                        }
                    ]
                },
            )
            self.assertEqual(updated.status, ObservationStatus.SUCCEEDED)
            self.assertEqual((root / "existing.txt").read_text(encoding="utf-8"), "after\n")

            current = (root / "existing.txt").read_bytes()
            renamed = runtime.call(
                "apply_patch",
                {
                    "changes": [
                        {
                            "op": "rename",
                            "path": "existing.txt",
                            "new_path": "renamed.txt",
                            "expected_hash": hashlib.sha256(current).hexdigest(),
                        }
                    ]
                },
            )
            self.assertEqual(renamed.status, ObservationStatus.SUCCEEDED)
            self.assertFalse((root / "existing.txt").exists())
            self.assertEqual((root / "renamed.txt").read_text(encoding="utf-8"), "after\n")

            current = (root / "renamed.txt").read_bytes()
            deleted = runtime.call(
                "apply_patch",
                {
                    "changes": [
                        {
                            "op": "delete",
                            "path": "renamed.txt",
                            "expected_hash": hashlib.sha256(current).hexdigest(),
                        }
                    ]
                },
            )
            self.assertEqual(deleted.status, ObservationStatus.SUCCEEDED)
            self.assertFalse((root / "renamed.txt").exists())

    def test_prepend_remains_rejected_without_disk_effects(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            before = (root / "existing.txt").write_text("before\n", encoding="utf-8")
            runtime = ToolRuntime(root)
            result = runtime.call(
                "apply_patch",
                {"changes": [{"op": "prepend", "path": "existing.txt", "content": "new\n"}]},
            )
            self.assertEqual(result.status, ObservationStatus.FAILED)
            self.assertEqual(result.error_class, "PATCH_CONFLICT")
            self.assertEqual((root / "existing.txt").read_text(encoding="utf-8"), "before\n")
            self.assertEqual(before, len("before\n"))

    def test_write_permission_remains_toolruntime_owned(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime = ToolRuntime(root, allow_writes=False)
            result = runtime.call(
                "apply_patch",
                {"changes": [{"op": "create", "path": "new.txt", "content": "new\n"}]},
            )
            self.assertEqual(result.status, ObservationStatus.DENIED)
            self.assertEqual(result.error_class, "POLICY_DENIED")
            self.assertFalse((root / "new.txt").exists())


if __name__ == "__main__":
    unittest.main()

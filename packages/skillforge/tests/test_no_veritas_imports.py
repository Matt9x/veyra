"""A16: structural boundary — no veritas.* dependency anywhere in src/ (AST scan)."""
from __future__ import annotations

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"

FORBIDDEN_PREFIXES = ("veritas",)


def _imported_roots(tree: ast.AST) -> set[str]:
    roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.module and node.level == 0:
                roots.add(node.module.split(".")[0])
    return roots


def test_no_veritas_imports_in_source():
    offenders = []
    scanned = 0
    for path in SRC.rglob("*.py"):
        scanned += 1
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for root in _imported_roots(tree):
            if root == "veritas_skillforge":
                continue
            if root.lower() in FORBIDDEN_PREFIXES or root.lower().startswith("veritas"):
                offenders.append(f"{path.name}: import {root}")
    assert scanned > 0
    assert not offenders, f"Veritas dependency detected: {offenders}"


def test_source_imports_are_stdlib_or_local_only():
    import sys

    stdlib = set(sys.stdlib_module_names)
    local = {"veritas_skillforge"}
    offenders = []
    for path in SRC.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for root in _imported_roots(tree):
            if root not in stdlib and root not in local:
                offenders.append(f"{path.name}: import {root}")
    assert not offenders, f"non-stdlib runtime dependency: {offenders}"

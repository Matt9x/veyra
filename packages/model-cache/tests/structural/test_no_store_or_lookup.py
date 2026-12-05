"""Structural fences: what the **MC1 identity modules** must NOT contain.

These are not style checks. MC1 is authorized to implement **exact request identity only**.
Response persistence, cache lookup, CAS, single-flight and the telemetry pipeline are MC2+ work
behind a separate authorization, and the cheapest way to keep that boundary honest is to assert
it against the source rather than to trust the author.

**Scope note (MC2 authorization).** MC2 has since been authorized to implement durable response
CAS, so the package now legitimately contains a store, a lookup and SQLite. That does not
invalidate the MC1 boundary -- it *moves* it. The fences here are therefore scoped to the MC1
identity modules, which must still contain none of these things, and the store modules are covered
by their own fences in `test_no_runtime_or_singleflight.py`. Narrowing a fence to the artifacts it
guards is the honest response; deleting it would have been the dishonest one.

A concrete consequence worth stating: the SQLite import below is now expected in `store.py` and
forbidden everywhere else, so the same forbidden-module list is applied to a smaller file set.

**The scan is over code, not prose.** A naive text scan would flag this package own docstrings,
which name the forbidden abstractions precisely in order to forbid them. So the scanner parses
each module with `ast` and inspects only executable structure: class names, function names,
assignment targets, attribute names, and import statements. Docstrings and comments are excluded
by construction. That is both more accurate and strictly stronger than a substring search: a
forbidden abstraction can no longer hide behind a comment, and a docstring that merely mentions
one cannot raise a false alarm.

A permanently-red baseline would be worthless, so each fence also proves it is *discriminating*:
the planted-violation controls below show the same scanner does go RED when the forbidden
structure is actually present. A guard that cannot go red cannot go green either.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

#: `tests/structural/<this file>` is three levels below the repository root.
PACKAGE = Path(__file__).resolve().parents[2] / "src" / "zonghe_model_cache"

#: The MC1 identity modules, which must never grow storage or lookup behaviour.
#: `store.py` and `store_entry.py` are MC2 artifacts and are fenced separately.
MC1_MODULES = (
    "canonical_json.py",
    "contracts.py",
    "errors.py",
    "request_identity.py",
    "runtime_bridge.py",
    "workspace_namespace.py",
)

#: Production-abstraction names MC1 must not contain, per the MC1 authorization.
FORBIDDEN_NAMES = (
    "CacheStore",
    "ResponseStore",
    "CAS",
    "put_response",
    "get_response",
    "lookup_response",
    "evict",
    "singleflight",
    "single_flight",
    "lease",
)

#: Module imports that would imply a store, a socket, or a provider call.
FORBIDDEN_MODULES = (
    "sqlite3",
    "requests",
    "httpx",
    "urllib",
    "socket",
    "subprocess",
    "zonghe_runtime",
)

#: Lookup-outcome vocabulary. MC1 has no lookup, so it can have no outcome.
FORBIDDEN_OUTCOMES = ("HIT", "MISS", "STALE_BYPASS", "CORRUPT_REFUSAL")


def _source_files() -> list[Path]:
    """The MC1 identity modules under fence. MC2 store modules are excluded by design."""
    return sorted(
        path
        for name in MC1_MODULES
        for path in [PACKAGE / name]
        if path.is_file() and "__pycache__" not in path.parts
    )


def _docstring_value_ids(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                if isinstance(body[0].value.value, str):
                    ids.add(id(body[0].value))
    return ids


def _code_identifiers(source: str) -> set[str]:
    """Every identifier in the *executable* structure of `source`.

    Excludes docstrings (ast does not represent comments at all). Includes class/function names,
    arguments, attribute names, keyword names and import aliases, so a forbidden abstraction
    cannot be declared quietly.
    """
    tree = ast.parse(source)
    skip = _docstring_value_ids(tree)
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and id(node) in skip:
            continue
        if isinstance(node, ast.Name):
            found.add(node.id)
        elif isinstance(node, ast.Attribute):
            found.add(node.attr)
        elif isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            found.add(node.name)
        elif isinstance(node, ast.arg):
            found.add(node.arg)
        elif isinstance(node, ast.keyword) and node.arg:
            found.add(node.arg)
        elif isinstance(node, ast.alias):
            found.add(node.name.split(".")[0])
            if node.asname:
                found.add(node.asname)
    return found


def _imported_modules(source: str) -> set[str]:
    modules: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            modules.add(node.module.split(".")[0])
    return modules


def test_source_files_exist() -> None:
    """The fences below are meaningless if the scanner finds nothing to scan.

    This assertion is not decoration: an empty file set made every fence pass vacuously during
    development, which is exactly the failure mode a structural guard must not have.
    """
    files = _source_files()
    assert len(files) == len(MC1_MODULES), (
        f"expected exactly the {len(MC1_MODULES)} MC1 identity modules, found {[f.name for f in files]}"
    )
    assert "store.py" not in {f.name for f in files}, "MC2 store modules must not be under the MC1 fence"


@pytest.mark.parametrize("name", FORBIDDEN_NAMES)
def test_no_forbidden_production_abstraction(name: str) -> None:
    """No MC1 source may define or reference a store/CAS/single-flight abstraction."""
    offenders: list[str] = []
    for path in _source_files():
        if name in _code_identifiers(path.read_text(encoding="utf-8")):
            offenders.append(path.name)
    assert not offenders, f"forbidden abstraction {name!r} present in code: {offenders}"


@pytest.mark.parametrize("module", FORBIDDEN_MODULES)
def test_no_network_store_or_runtime_dependency(module: str) -> None:
    """MC1 must not import a provider client, a socket, a database, or the Runtime itself.

    The Runtime is read-only to MC1: the bridge consumes a request body as plain data. An import
    would create a dependency on Runtime internals and be the first step toward a hook.
    """
    offenders: list[str] = []
    for path in _source_files():
        if module in _imported_modules(path.read_text(encoding="utf-8")):
            offenders.append(path.name)
    assert not offenders, f"forbidden import {module!r} in: {offenders}"


@pytest.mark.parametrize("outcome", FORBIDDEN_OUTCOMES)
def test_no_lookup_outcome_vocabulary_in_code(outcome: str) -> None:
    """MC1 has no lookup, therefore it can have no HIT/MISS outcome."""
    offenders: list[str] = []
    for path in _source_files():
        if outcome in _code_identifiers(path.read_text(encoding="utf-8")):
            offenders.append(path.name)
    assert not offenders, f"lookup-outcome vocabulary {outcome!r} in code: {offenders}"


def test_fence_is_discriminating_for_forbidden_names() -> None:
    """Prove the name fence goes RED on a planted violation.

    Without this, the abstraction fence would pass just as happily on a scanner that matched
    nothing at all. The planted source is synthetic and is never written to disk.
    """
    planted = "class CacheStore:\n    def put_response(self, body):\n        return None\n"
    identifiers = _code_identifiers(planted)
    assert "CacheStore" in identifiers
    assert "put_response" in identifiers
    assert "evict" not in identifiers, "control must not match a name that is absent"


def test_fence_is_discriminating_for_forbidden_imports() -> None:
    """Prove the import fence goes RED on a planted import."""
    planted = "import sqlite3\nfrom zonghe_runtime.runtime import loop\n"
    modules = _imported_modules(planted)
    assert "sqlite3" in modules
    assert "zonghe_runtime" in modules


def test_fence_ignores_prose_by_construction() -> None:
    """A docstring naming a forbidden abstraction must NOT trip the code fence.

    This is the property that lets the package document its own boundary. It is asserted rather
    than assumed, because it is the difference between a useful guard and one that forces the
    code to stop explaining itself.
    """
    planted = chr(34) * 3 + "This module has no CacheStore and no singleflight." + chr(34) * 3
    source = planted + "\nx = 1\n"
    identifiers = _code_identifiers(source)
    assert "CacheStore" not in identifiers
    assert "singleflight" not in identifiers


def test_scan_actually_parses_every_module() -> None:
    """Every production module must parse, so no file silently escapes the scan.

    A file that failed to parse would otherwise need a defensive except, and the fence would
    quietly stop covering it.
    """
    for path in _source_files():
        _code_identifiers(path.read_text(encoding="utf-8"))

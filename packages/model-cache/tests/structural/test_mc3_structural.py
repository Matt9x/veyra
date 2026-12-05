"""MC3 structural fences: what the coordination modules must NOT contain.

MC3 is authorized to build process-local single-flight, so it MAY use `threading`, `Condition`-style
primitives and waiting constructs -- unlike the MC2 store, which is fenced against exactly those.

What MC3 may still never do: import the Runtime or Core, touch the network, open credentials, implement a
**cross-process** lease, write Runtime/Core state, mint an EvidenceRecord, or decide DONE. The
cross-process fence is the interesting one: MC3 is process-local BY DESIGN, so a durable or
file-lock-based flight ownership would be a scope violation rather than an optimization.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parents[2] / "src" / "zonghe_model_cache"

#: The MC3 coordination modules under fence.
MC3_MODULES = ("flight.py", "flight_identity.py", "flight_errors.py")

#: Imports no MC3 production module may make.
FORBIDDEN_IMPORTS = (
    "zonghe_runtime",
    "veritas",
    "zonghe_core",
    "requests",
    "httpx",
    "urllib",
    "socket",
    "subprocess",
    "multiprocessing",
)

#: Identifiers that would indicate CROSS-PROCESS or PERSISTENT flight ownership, which MC3 must not have.
CROSS_PROCESS_NAMES = (
    "flock",
    "fcntl",
    "msvcrt",
    "lockf",
    "named_mutex",
    "redis",
    "heartbeat",
    "leader_election",
    "file_lock",
    "persistent_flight",
    "durable_flight",
)

#: Identifiers that would indicate MC4 telemetry creeping into MC3.
TELEMETRY_NAMES = (
    "cost_saved",
    "hit_rate",
    "miss_rate",
    "token_saved",
    "billing",
    "dashboard",
)

#: Identifiers that would indicate authority or Runtime facts being minted in MC3.
AUTHORITY_NAMES = (
    "EvidenceRecord",
    "Receipt",
    "Observation",
    "core_verdict",
    "decide_done",
)


def _source_files() -> list[Path]:
    return sorted(path for name in MC3_MODULES for path in [PACKAGE / name] if path.is_file())


def _code_identifiers(source: str) -> set[str]:
    tree = ast.parse(source)
    skip: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                if isinstance(body[0].value.value, str):
                    skip.add(id(body[0].value))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and id(node) in skip:
            continue
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            names.add(node.name)
        elif isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, ast.arg):
            names.add(node.arg)
    return names


def _imported_modules(source: str) -> set[str]:
    modules: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            modules.add(node.module.split(".")[0])
    return modules


def test_mc3_modules_exist() -> None:
    files = _source_files()
    assert len(files) == len(MC3_MODULES), f"expected the MC3 modules, found {[f.name for f in files]}"


@pytest.mark.parametrize("module", FORBIDDEN_IMPORTS)
def test_no_runtime_core_or_network_import(module: str) -> None:
    offenders = [
        path.name
        for path in _source_files()
        if module in _imported_modules(path.read_text(encoding="utf-8"))
    ]
    assert not offenders, f"forbidden import {module!r} in: {offenders}"


@pytest.mark.parametrize("name", CROSS_PROCESS_NAMES)
def test_no_cross_process_or_persistent_flight_ownership(name: str) -> None:
    """MC3 is PROCESS-LOCAL by design; cross-process ownership is a separate phase."""
    offenders = []
    for path in _source_files():
        if name in _code_identifiers(path.read_text(encoding="utf-8")):
            offenders.append(path.name)
    assert not offenders, f"cross-process construct {name!r} in: {offenders}"


@pytest.mark.parametrize("name", TELEMETRY_NAMES)
def test_no_telemetry_pipeline_in_mc3(name: str) -> None:
    offenders = []
    for path in _source_files():
        if name in _code_identifiers(path.read_text(encoding="utf-8")):
            offenders.append(path.name)
    assert not offenders, f"telemetry construct {name!r} in: {offenders}"


@pytest.mark.parametrize("name", AUTHORITY_NAMES)
def test_no_authority_minted_in_mc3(name: str) -> None:
    """A flight outcome is local coordination truth, never authority."""
    offenders = []
    for path in _source_files():
        if name in _code_identifiers(path.read_text(encoding="utf-8")):
            offenders.append(path.name)
    assert not offenders, f"authority construct {name!r} in: {offenders}"


def test_mc3_may_use_threading_but_the_store_may_not() -> None:
    """The two fences must stay OPPOSITE, and the difference must be visible in the code."""
    flight_imports = _imported_modules((PACKAGE / "flight.py").read_text(encoding="utf-8"))
    assert "threading" in flight_imports, "MC3 coordination necessarily uses threading"

    store_imports = _imported_modules((PACKAGE / "store.py").read_text(encoding="utf-8"))
    assert "sqlite3" in store_imports
    store_identifiers = _code_identifiers((PACKAGE / "store.py").read_text(encoding="utf-8"))
    for banned in ("Flight", "Waiter", "singleflight", "FlightKey"):
        assert banned not in store_identifiers, (
            f"the MC2 store must not contain coordination concept {banned!r}"
        )


def test_mc3_does_not_touch_sqlite_or_the_store() -> None:
    """A FlightKey must never be persisted into MC2; a process restart forgetting flights is expected."""
    for path in _source_files():
        source = path.read_text(encoding="utf-8")
        assert "sqlite3" not in _imported_modules(source), f"{path.name} must not touch SQLite directly"
        assert "store" not in _imported_modules(source), f"{path.name} must not import the MC2 store"
        assert "flight_identity" not in _imported_modules(source) or path.name != "store.py"


def test_fence_is_discriminating() -> None:
    planted = (
        "import zonghe_runtime\n"
        "def flock(path): ...\n"
        "def cost_saved(): ...\n"
        "class EvidenceRecord: ...\n"
    )
    identifiers = _code_identifiers(planted)
    assert "flock" in identifiers
    assert "cost_saved" in identifiers
    assert "EvidenceRecord" in identifiers
    assert "zonghe_runtime" in _imported_modules(planted)


def test_fence_ignores_prose_by_construction() -> None:
    planted = chr(34)*3 + "This module has no flock and no EvidenceRecord." + chr(34)*3 + "\n\nx = 1\n"
    identifiers = _code_identifiers(planted)
    assert "flock" not in identifiers
    assert "EvidenceRecord" not in identifiers
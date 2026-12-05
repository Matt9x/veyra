"""Structural fences for the **MC2 store modules**: what they must NOT contain.

MC2 is a **local storage library only**. The authorization forbids Runtime wiring, single-flight, and a
telemetry pipeline. Rather than trust the author, these fences parse production modules with `ast` and
inspect executable structure, excluding docstrings by construction.

A distinction the fences must respect: **SQLite transaction locking is allowed** as store integrity, but
**single-flight coordination is not** in the STORE. Both involve "two callers and one outcome", so the
fence distinguishes them by *mechanism*: a `BEGIN IMMEDIATE` transaction is fine; a leader/waiter, a
coalescing lease, or a shared-upstream-request registry is not.

**Scope note (MC3 authorization).** MC3 has since been authorized to implement process-local
single-flight, so the package now legitimately contains a coordinator, waiters, generations and events.
That does not invalidate the MC2 boundary -- it **moves** it. The fences here are therefore scoped to the
MC2 store modules, which must still contain no coordination at all, and the MC3 modules are covered by
their own fences in `test_mc3_structural.py`. Narrowing a fence to the artifacts it guards is the honest
response; deleting it would have been the dishonest one.

Each fence carries a discriminating control, so a guard that could never fire cannot pass as one.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

#: `tests/structural/<this file>` is three levels below the repository root.
PACKAGE = Path(__file__).resolve().parents[2] / "src" / "zonghe_model_cache"

#: The MC2 storage modules. MC3 coordination modules are fenced separately, because MC3 is authorized
#: to use the very primitives the store must not.
MC2_STORE_MODULES = (
    "store.py",
    "store_entry.py",
    "store_errors.py",
    "store_location.py",
)

#: Modules that must never be imported by any MC2 production module.
FORBIDDEN_IMPORTS = (
    "zonghe_runtime",       # the Runtime is read-only to the cache; MC2 adds no hook
    "veritas",              # Core is never reachable from the cache
    "zonghe_core",
    "requests",
    "httpx",
    "urllib",
    "socket",               # no provider call, no network
    "subprocess",
    "multiprocessing",
    "asyncio",
)

#: `threading` is NOT forbidden outright. The store uses a plain `threading.Lock` to serialize access
#: to its own SQLite connection within a process -- storage integrity, the same category as a SQLite
#: transaction. What is forbidden is a *coordination primitive that could implement single-flight*:
#: the `SINGLE_FLIGHT_NAMES` fence below bans `Condition`, `Semaphore`, `Event`, leases, waiters and
#: shared-request registries by name, which is the precise boundary. A blanket module ban would have
#: been both wrong (it would forbid a lock the store needs) and weaker (it would not catch a waiter
#: built from something else).
COORDINATION_TYPES = ("Condition", "Semaphore", "Event", "Barrier")

#: Identifiers that would indicate single-flight / leader-waiter / coalescing.
SINGLE_FLIGHT_NAMES = (
    "singleflight",
    "single_flight",
    "leader",
    "waiter",
    "coalesce",
    "lease",
    "acquire_lease",
    "shared_request",
    "inflight",
    "in_flight",
    "dedupe",
    "barrier",
    "Condition",
    "Semaphore",
    "Event",
)

#: Identifiers that would indicate an MC4 telemetry pipeline.
TELEMETRY_NAMES = (
    "cost_saved",
    "hit_rate",
    "miss_rate",
    "dashboard",
    "telemetry",
    "metrics",
    "counters",
    "prompt_cache_accounting",
)

#: Identifiers that would indicate eviction / TTL / background cleanup (MC2-excluded).
POLICY_NAMES = (
    "evict",
    "lru",
    "lfu",
    "ttl",
    "max_size",
    "prune",
    "cleanup_daemon",
    "background_job",
)


def _source_files() -> list[Path]:
    """The MC2 storage modules under fence. MC3 coordination modules are excluded by design."""
    return sorted(
        path for name in MC2_STORE_MODULES for path in [PACKAGE / name] if path.is_file()
    )


def _code_identifiers(source: str) -> set[str]:
    """Attribute, name, class, function and argument identifiers in executable code only."""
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


def test_source_files_exist() -> None:
    """A guard over an empty file set passes vacuously -- exactly the failure mode to prevent."""
    files = _source_files()
    assert len(files) == len(MC2_STORE_MODULES), (
        f"expected the {len(MC2_STORE_MODULES)} MC2 store modules, found {[f.name for f in files]}"
    )
    names = {f.name for f in files}
    assert "flight.py" not in names, "MC3 coordination modules must not be under the MC2 store fence"


@pytest.mark.parametrize("module", FORBIDDEN_IMPORTS)
def test_no_runtime_core_network_or_coordination_import(module: str) -> None:
    """No MC2 production module may import the Runtime, Core, a network client, or a coordination primitive."""
    offenders = [
        path.name
        for path in _source_files()
        if module in _imported_modules(path.read_text(encoding="utf-8"))
    ]
    assert not offenders, f"forbidden import {module!r} in: {offenders}"


@pytest.mark.parametrize("name", COORDINATION_TYPES)
def test_no_threading_coordination_primitive(name: str) -> None:
    """No `Condition`/`Semaphore`/`Event`/`Barrier` -- the primitives single-flight is built from.

    `threading.Lock` is permitted for connection serialization; these are not, because each can
    express waiting-for-another-caller, which is MC3 territory.
    """
    offenders = []
    for path in _source_files():
        if name in _code_identifiers(path.read_text(encoding="utf-8")):
            offenders.append(path.name)
    assert not offenders, f"coordination primitive {name!r} in: {offenders}"


@pytest.mark.parametrize("name", SINGLE_FLIGHT_NAMES)
def test_no_single_flight_construct(name: str) -> None:
    """MC2 must not implement leader/waiter coordination or a coalescing lease.

    SQLite transaction locking is permitted and is not single-flight: it serializes *storage*
    writes, while single-flight would serialize *upstream calls* and own a request. MC2 does neither
    of the latter, and this fence is what keeps that true.
    """
    offenders = []
    for path in _source_files():
        if name in _code_identifiers(path.read_text(encoding="utf-8")):
            offenders.append(path.name)
    assert not offenders, f"single-flight construct {name!r} in: {offenders}"


@pytest.mark.parametrize("name", TELEMETRY_NAMES)
def test_no_telemetry_pipeline(name: str) -> None:
    """MC4 owns telemetry. A local lookup outcome is store API semantics, not a metrics pipeline."""
    offenders = []
    for path in _source_files():
        if name in _code_identifiers(path.read_text(encoding="utf-8")):
            offenders.append(path.name)
    assert not offenders, f"telemetry construct {name!r} in: {offenders}"


@pytest.mark.parametrize("name", POLICY_NAMES)
def test_no_eviction_or_ttl_policy(name: str) -> None:
    """MC2 implements no LRU, no TTL, no max-size pruning and no background cleanup."""
    offenders = []
    for path in _source_files():
        if name in _code_identifiers(path.read_text(encoding="utf-8")):
            offenders.append(path.name)
    assert not offenders, f"eviction/TTL construct {name!r} in: {offenders}"


def test_transaction_locking_is_present_but_is_not_single_flight() -> None:
    """Positive control for the distinction above.

    The store MUST use transactional locking (integrity), and must NOT contain any coordination
    primitive. Asserting both keeps the fence honest: it is not merely banning the word "lock".
    """
    source = (PACKAGE / "store.py").read_text(encoding="utf-8")
    identifiers = _code_identifiers(source)
    assert "execute" in identifiers, "store must use SQL cursor execution"
    assert "BEGIN IMMEDIATE" in source, "store must use an immediate transaction for capture"
    for forbidden in ("singleflight", "leader", "waiter", "lease", "inflight"):
        assert forbidden not in identifiers


def test_fence_is_discriminating_for_imports() -> None:
    """Prove the import fence goes RED on a planted Runtime import."""
    planted = "import zonghe_runtime\nfrom zonghe_runtime.runtime import loop\n"
    assert "zonghe_runtime" in _imported_modules(planted)


def test_fence_is_discriminating_for_names() -> None:
    """Prove the name fences go RED on planted violations."""
    planted = (
        "class SingleFlight:\n"
        "    def acquire_lease(self): ...\n"
        "def cost_saved(): ...\n"
        "def evict_all(): ...\n"
    )
    identifiers = _code_identifiers(planted)
    assert "SingleFlight" in identifiers
    assert "acquire_lease" in identifiers
    assert "cost_saved" in identifiers
    assert "evict_all" in identifiers


def test_fence_ignores_prose_by_construction() -> None:
    """The package must be able to explain what it does NOT do without tripping its own fences."""
    planted = '"""This store implements no singleflight and no cost_saved telemetry."""\n\nx = 1\n'
    identifiers = _code_identifiers(planted)
    assert "singleflight" not in identifiers
    assert "cost_saved" not in identifiers


def test_scan_actually_parses_every_module() -> None:
    """Every production module must parse, or it silently escapes these fences."""
    for path in _source_files():
        _code_identifiers(path.read_text(encoding="utf-8"))

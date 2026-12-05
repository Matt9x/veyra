"""R9 — the Core ZR-ABI production-interface boundary: **current at ABI/0.3**.

**What this file used to be.** At C0 it was `test_r9_core_abi_gap.py`, a set of controls that measured
the *absence* of a Core peer: `open_run` / `authorize_action` / `record_event` / `task_authority` /
`hypercall` / `ZR-PROTOCOL` / `framed` returned **zero hits** in `core`, and the
Runtime had no client for one. Those readings were true, and they were the evidence that made C1
authorisable. **They are preserved as history in `docs/r9/R9-CORE-ABI-MAPPING.md` §4 and in the C0
commit `6b6d2a6`** — this file is not a rewriting of that record, it is the deliberate supersession
§17 of the C1 brief requires: a control whose expected result is *"there is no peer"* becomes a lie the
moment a peer exists.

**What it asserts now.** The production boundary is **present**, on both sides, and the invariants that
must hold for every checkpoint after it:

* Core publishes the peer, and it is exactly the **five** signed hypercalls of `ZR-ABI/0.3` (a sixth is
  a finding);
* the schema export is deterministic and carries the protocol and digest the wire contract freezes;
* the peer does **not** perform the completion transition — the DONE authority stays single and Core's;
* the Runtime's client seam has no authority setter **and no event writer**, and neither side imports
  the other;
* the frozen mapping still names an authority owner for every operation.

**The ABI/0.2 sixth is history.** `record_event` was removed by R9 C2-R0 — see
`ABI_0_2_RECORD_EVENT_AUTHORITY_INJECTION_FINDING` and
`tests/contract/test_r9_c2r0_semantic_admission.py`. This file asserts its absence on **both** sides,
because ABI/0.2 is preserved as evidence and is not a production compatibility mode.

**Cross-repository controls are explicit about their dependency.** They read the Core checkout as a
sibling directory and skip with a reason when it is absent, so a Runtime-only checkout reports a skip
rather than a false green.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys

import pytest

from zonghe_runtime.abi import Hypercall
from zonghe_runtime.runtime.core_client import CoreClient

pytestmark = pytest.mark.benchmark

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
RUNTIME_SRC = REPO_ROOT / "src" / "zonghe_runtime"
CORE_ROOT = REPO_ROOT.parent / "core"
CORE_SRC = CORE_ROOT / "src" / "veritas"
PEER_MODULE = CORE_SRC / "zr_abi.py"
MAPPING = REPO_ROOT / "docs" / "r9" / "R9-CORE-ABI-MAPPING.md"

#: The **six** signed hypercalls of `ZR-ABI/0.4`, and the four signed view names.
#:
#: ABI/0.2 had six, of which `record_event` — the one that admitted a Guest frame naming any Core
#: `EventKind`, with no allow-list anywhere, and whose forged `CRITERION_ACCEPTED` permanently wedged
#: authority derivation for a whole task — is removed, not renamed. ABI/0.4 = ABI/0.3's five plus
#: ONE new effect-settlement operation, `settle_effect` (R9 C2-R2B), dispatched onto Core's extracted
#: settlement seam. `HISTORICAL_OPERATIONS_0_2` on the Core side and `HISTORICAL_HYPERCALLS_0_2` on
#: this side keep the superseded six as record.
SIGNED_OPERATIONS: tuple[str, ...] = (
    "open_run",
    "view",
    "authorize_action",
    "settle_effect",
    "propose_finish",
    "lease",
)
SIGNED_VIEW_NAMES: tuple[str, ...] = ("AUTHORITY", "OBLIGATIONS", "COUNTERS", "TASK_AUTHORITY")

#: `ZR-ABI/0.2`'s set, kept for the record. Nothing may re-enter it.
HISTORICAL_OPERATIONS_0_2: tuple[str, ...] = (
    "open_run", "view", "authorize_action", "record_event", "propose_finish", "lease",
)

#: §7 of the C1 brief. Still not operations, and still asserted absent.
FORBIDDEN_SETTERS: tuple[str, ...] = (
    "mark_done",
    "set_verified",
    "set_verification_status",
    "admit_evidence",
    "grant_permission",
)

#: R9 C2-R0. The ABI/0.2 sixth, forbidden on **both** sides of the boundary.
FORBIDDEN_OPERATIONS: tuple[str, ...] = ("record_event",)


def _core_available() -> bool:
    return PEER_MODULE.is_file()


def _core_env() -> dict:
    return {**os.environ, "PYTHONPATH": str(CORE_SRC)}


@pytest.fixture(scope="module")
def core_schema() -> dict:
    """The live schema export, run as Core's own module — never imported by the Runtime."""
    if not _core_available():
        pytest.skip(f"the Core peer is not present at {PEER_MODULE}")
    proc = subprocess.run(
        [sys.executable, "-m", "veritas.zr_abi", "--export-schema"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", env=_core_env(), timeout=180, check=True,
    )
    return json.loads(proc.stdout)


# ======================================================================================
# The boundary is present — the positive reading that replaces the C0 gap
# ======================================================================================


def test_the_core_production_peer_exists(core_schema) -> None:
    """Was: *"Core publishes no ZR-ABI peer"* (C0, true then). Is: it publishes one, exactly the six signed ops of ABI/0.4."""
    assert core_schema["protocol"] == "ZR-ABI/0.4"
    assert sorted(core_schema["operations"]) == sorted(SIGNED_OPERATIONS), (
        f"the peer's operation set is {sorted(core_schema['operations'])}; the signed set is "
        f"{sorted(SIGNED_OPERATIONS)} — an unsigned operation is a finding, not a convenience"
    )
    assert core_schema["view_names"] == list(SIGNED_VIEW_NAMES)
    assert core_schema["max_frame_bytes"] == 1 << 20
    for forbidden in FORBIDDEN_OPERATIONS:
        assert forbidden not in core_schema["operations"], (
            f"ABI/0.2's {forbidden!r} is back in the ABI/0.3 publication; its absence is the finding's "
            f"repair, not a preference"
        )


def test_the_schema_export_is_deterministic_and_self_describing(core_schema) -> None:
    """§11 — the Runtime pins the digest of exactly these bytes, so they must be stable."""
    first = subprocess.run(
        [sys.executable, "-m", "veritas.zr_abi", "--export-schema"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", env=_core_env(), timeout=180, check=True,
    ).stdout
    assert first == json.dumps(core_schema, indent=2, sort_keys=True) + "\n", (
        "the export is not stable across runs"
    )
    assert str(CORE_ROOT) not in first, "the export leaks a machine-local absolute path"
    body = {k: v for k, v in core_schema.items() if k != "schema_digest"}
    recomputed = hashlib.sha256(
        json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()[:16]
    assert recomputed == core_schema["schema_digest"], "the digest does not cover the document"


def test_the_peer_does_not_own_the_completion_transition() -> None:
    """The invariant that nearly did not hold, and the reason it is now a control.

    Core's own governance control asserts that `RunState.finish()` appears in **exactly one file**, and
    that file is `runner.py`. The first cut of the peer performed the transition, which made it a
    second DONE producer and reddened Core's authority suite. The peer now records Core's verdict and
    returns it.

    **Consequence, asserted as a property rather than described:** no frame can produce DONE, so
    `false_done` is zero at the transport layer by construction. The sweep is case-sensitive for the
    same reason Core's is — `RunState.finish()` is a *mention*, `state.finish()` is a *call*.
    """
    if not _core_available():
        pytest.skip(f"the Core peer is not present at {PEER_MODULE}")
    source = PEER_MODULE.read_text(encoding="utf-8")
    calls = [
        number
        for number, line in enumerate(source.splitlines(), 1)
        if "state.finish()" in line and not line.lstrip().startswith(("#", '"', "'"))
    ]
    assert calls == [], (
        f"the peer performs the completion transition again (lines {calls}); the DONE authority is "
        f"single and it is runner.py's"
    )


def test_core_still_has_exactly_one_done_producer() -> None:
    """The governance control re-asserted from the Runtime side, over Core's own source.

    Reading it here means a later Runtime-side change that added a finisher would be caught by a
    Runtime control too, rather than only by Core's suite.
    """
    if not CORE_SRC.is_dir():
        pytest.skip(f"the Core checkout is not present at {CORE_ROOT}")
    sites = sorted(
        path.name
        for path in CORE_SRC.rglob("*.py")
        for line in path.read_text(encoding="utf-8").splitlines()
        if "state.finish()" in line and not line.lstrip().startswith(("#", '"', "'"))
    )
    counts: dict[str, int] = {}
    for name in sites:
        counts[name] = counts.get(name, 0) + 1
    assert set(counts) == {"runner.py"}, (
        f"a second DONE producer appeared: {sorted(counts)}"
    )


# ======================================================================================
# The invariants that must survive every checkpoint
# ======================================================================================


def test_the_signed_operation_inventory_is_exactly_seven_client_methods() -> None:
    """The Runtime's seam and the signed enum agree, and both are the ABI/0.4 six plus
    `task_authority` — which is not a hypercall but a projection read carried on the client protocol
    (see `R9-CORE-ABI-MAPPING.md`).

    **R9 C2-R0 removed `record_event` from both halves.** The control asserts the absence explicitly
    as well as by exact set equality, because a set equality that silently loses a member is not a
    guard against that member returning.
    """
    methods = {
        name for name in dir(CoreClient)
        if not name.startswith("_") and callable(getattr(CoreClient, name))
    }
    assert methods == {
        "open_run", "view", "propose_finish", "authorize_action", "settle_effect",
        "task_authority", "lease",
    }, sorted(methods)
    for forbidden in FORBIDDEN_OPERATIONS:
        assert forbidden not in methods, f"CoreClient grew {forbidden!r} back"
        assert not hasattr(CoreClient, forbidden)
    assert {h.value for h in Hypercall} == set(SIGNED_OPERATIONS), sorted(h.value for h in Hypercall)
    assert len(Hypercall) == 6, [h.value for h in Hypercall]


def test_the_historical_abi_0_2_inventory_is_preserved_and_disjoint() -> None:
    """ABI/0.2 is **evidence**, so its inventory is kept — and consulted by nothing.

    Both halves matter. Deleting the historical set would erase six rounds of conformance measurement;
    letting a live surface grow a member from it would be the compatibility mode the owner ruling
    forbids. So the tuple is asserted intact *and* asserted disjoint from everything live.
    """
    from zonghe_runtime.abi import HISTORICAL_HYPERCALLS_0_2

    assert HISTORICAL_HYPERCALLS_0_2 == HISTORICAL_OPERATIONS_0_2, (
        "the Runtime's historical ABI/0.2 inventory drifted from the frozen record"
    )
    live = {h.value for h in Hypercall}
    assert set(HISTORICAL_HYPERCALLS_0_2) - live == set(FORBIDDEN_OPERATIONS), (
        "the historical set and the live surface differ by something other than the removed sixth"
    )
    assert len(HISTORICAL_HYPERCALLS_0_2) == 6


def test_the_client_protocol_has_no_authority_setter() -> None:
    source = (RUNTIME_SRC / "runtime" / "core_client.py").read_text(encoding="utf-8")
    for forbidden in FORBIDDEN_SETTERS:
        assert not hasattr(CoreClient, forbidden), f"CoreClient grew {forbidden!r}"
    assert "no `mark_done`" in source, "the seam's absent-by-design note was removed"


def test_protocol_peers_are_import_isolated_except_for_the_cli_shim() -> None:
    """Only the Core CLI compatibility entry point may route into Runtime."""
    assert CORE_SRC.is_dir()
    offenders = []
    for src, forbidden in ((RUNTIME_SRC, "veritas"), (CORE_SRC, "zonghe_runtime")):
        for path in sorted(src.rglob("*.py")):
            relative = path.relative_to(src).as_posix()
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if (
                        src == CORE_SRC
                        and relative == "native_entrypoints.py"
                        and node.module == "zonghe_runtime.runtime.native_cli"
                        and [(alias.name, alias.asname) for alias in node.names] == [("main", None)]
                    ):
                        continue
                    names = [node.module]
                else:
                    continue
                offenders.extend(
                    f"{relative}:{node.lineno} imports {name}"
                    for name in names
                    if name.split(".")[0] == forbidden
                )
    assert not offenders, offenders


@pytest.mark.legacy
def test_the_mapping_still_names_an_authority_owner_for_every_operation() -> None:
    assert MAPPING.is_file(), f"{MAPPING} is missing"
    text = MAPPING.read_text(encoding="utf-8")
    owned = [line for line in text.splitlines() if line.startswith("| ") and "**Core**" in line]
    assert len(owned) >= 9, f"the mapping names {len(owned)} authority-owned operations"
    rows = [line for line in text.splitlines() if re.match(r"^\|\s*\d+\s*\|", line)]
    for line in rows:
        for forbidden in FORBIDDEN_SETTERS:
            assert forbidden not in line, (
                f"the mapping introduces {forbidden!r} as an operation: {line.strip()[:100]}"
            )
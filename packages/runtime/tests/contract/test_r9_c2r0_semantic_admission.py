"""R9 C2-R0 — the semantic admission table is CLOSED and EMPTY, and ABI/0.3 keeps it that way.

**What this suite pins.** The completion of the §5 table
(`docs/r9/R9-C2R0-SEMANTIC-ADMISSION-TABLE.md`) produced **zero** members: no fact class is
simultaneously Guest-originated, Core-durable-required, verification/settlement/recovery/completion-
consuming, and already legitimately represented in Core. `record_event` therefore has
**no production semantic subject** (`RECORD_EVENT_PRODUCTION_SUBJECT = NONE`), and the owner ruled
Result B: **ABI/0.3 removes the operation**.

Two rulings are carried here rather than re-derived, and they are different in kind:

* the **semantic** ruling (`RECORD_EVENT_HAS_NO_PRODUCTION_SUBJECT`) says the operation had nothing to
  carry;
* the **security** ruling (`ABI_0_2_RECORD_EVENT_AUTHORITY_INJECTION_FINDING`) says the operation was
  actively dangerous — it admitted a Guest frame naming any Core `EventKind`, and a forged
  `CRITERION_ACCEPTED` permanently wedged authority derivation for a whole task.

Either one alone would justify removal. Together they make the *shape* of the repair non-negotiable:
**structural absence, not a denylist.** A denylist was prototyped this round (17 authority-bearing
kinds, refused with `FORBIDDEN_AUTHORITY_FIELD`) and removed, because it guards a door that still
exists and goes stale the moment Core adds a kind.

The controls below are paired with planted regressions and shown to go RED, because a guard that
cannot fail is a comment.

**Cross-repo by design.** The production peer is Core's (`veritas/zr_abi.py`), and both defects lived
at or near it. The Runtime's own boundary suite already reads that module's source and spawns it as a
subprocess, so the peer's structural properties are asserted here as well as in Core: one repo's test
suite must not be the only thing standing between a transport and an authority.
"""

from __future__ import annotations

import ast
import json
import os
import pathlib
import struct
import subprocess
import sys

import pytest

from zonghe_runtime.abi import HISTORICAL_HYPERCALLS_0_2, Hypercall, RuntimeEventKind
from zonghe_runtime.runtime.core_client import CoreClient

pytestmark = pytest.mark.benchmark

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
RUNTIME_SRC = REPO_ROOT / "src" / "zonghe_runtime"
CORE_ROOT = REPO_ROOT.parent / "core"
CORE_SRC = CORE_ROOT / "src" / "veritas"
PEER_MODULE = CORE_SRC / "zr_abi.py"
RESOLUTION_MODULE = CORE_SRC / "evidence_resolution.py"

#: The six signed operations of `ZR-ABI/0.4`, and the ABI/0.2 sixth that is now history.
#: ABI/0.4 = ABI/0.3's five plus `settle_effect` (R9 C2-R2B); `record_event` is still gone.
SIGNED_OPERATIONS: tuple[str, ...] = (
    "open_run", "view", "authorize_action", "settle_effect", "propose_finish", "lease",
)
REMOVED_OPERATION = "record_event"


# ======================================================================================
# The table, as data -- so "complete" is checkable rather than asserted
# ======================================================================================

#: Every candidate fact class the table examined. The tuple is
#: (fact_class, owning_layer, crosses_by, record_event_subject)
#: and it is the machine-readable form of §2's rows.
TABLE: tuple[tuple[str, str, str, bool], ...] = (
    # Runtime telemetry: durable already, in the Runtime's own store, consumed by nothing in Core.
    ("runtime_lifecycle", "Runtime telemetry", "none -- stays Runtime-local", False),
    ("runtime_action_proposal", "Runtime telemetry", "authorize_action", False),
    ("proof_state_read", "Runtime telemetry", "it is a read of view", False),
    ("context_compiled", "Runtime telemetry", "none -- stays Runtime-local", False),
    ("recovery_procedure", "Runtime telemetry", "open_run replay", False),
    ("delegation_lineage", "Runtime telemetry", "none -- stays Runtime-local", False),
    # Core-owned facts: Core produces them from its own execution, never from a frame.
    ("core_finish_decision", "Core durable event", "the propose_finish RESPONSE", False),
    ("tool_settlement", "Core durable event", "authorize_action carries effect_class", False),
    ("message_admission", "Core durable event", "none -- no Guest dataflow exists", False),
    ("question_answer", "Core durable event", "none -- Core's own answer surface", False),
    ("experience_record", "Core durable event", "none -- Core's recording substrate", False),
    ("lease_writer", "Core durable event", "lease", False),
    ("permission_decision", "Core durable event", "the authorize_action RESPONSE", False),
    # Authority-bearing: must not cross at all.
    ("criterion_proposal", "Core durable event", "none -- authority", False),
    ("criterion_acceptance", "Core durable event", "none -- authority", False),
    ("verification_finished", "Core durable event", "none -- authority", False),
    ("run_terminal_done", "Core durable event", "none -- authority", False),
    ("approval_resolved", "Core durable event", "none -- authority", False),
    # The one that fails on its own semantics rather than on routing.
    ("observation_material", "Core EvidenceRecord", "propose_finish locator claims", False),
    # Already routed.
    ("task_specification", "Core input", "open_run(spec_ref)", False),
)

#: The authority-bearing Core kinds ABI/0.2 admitted from a Guest frame and ABI/0.3 must make
#: **unsayable**. Kept as the historical probe set: the closing sweep frames each one and requires the
#: same single refusal, because there is no operation left that could carry it.
AUTHORITY_BEARING_PROBE: tuple[str, ...] = (
    "CRITERION_ACCEPTED", "RUN_TERMINAL", "VERIFICATION_FINISHED",
    "AUTHORIZATION_DECIDED", "APPROVAL_RESOLVED",
)

#: The full historical set the prototype denylist covered, for the record and for the sweep.
HISTORICAL_DENYLIST_MEMBERS: tuple[str, ...] = (
    "CRITERION_PROPOSED", "CRITERION_ACCEPTED",
    "VERIFICATION_STARTED", "VERIFICATION_FINISHED", "RUN_TERMINAL", "DECISION_VALIDATED",
    "AUTHORIZATION_DECIDED", "APPROVAL_REQUESTED", "APPROVAL_RESOLVED",
    "RUN_LEASE_ACQUIRED", "RUN_LEASE_RELEASED", "RUN_LEASE_LOST",
    "TOOL_INTENT_RECORDED", "TOOL_EXECUTION_STARTED", "TOOL_SETTLED",
    "TASK_CREATED", "CHECKPOINT_SAVED",
)


def _core_available() -> bool:
    return PEER_MODULE.is_file() and RESOLUTION_MODULE.is_file()


# ======================================================================================
# 1. The table closes, and closes empty
# ======================================================================================


def test_the_admission_table_has_no_record_event_subject() -> None:
    """§1/§9: every candidate was examined, and none is a `record_event` subject.

    This asserts the *shape* of the conclusion: if a future round derives a genuine subject, it must
    arrive as a new row with an owner ruling, and this control will say so rather than stay silent.
    """
    subjects = [row for row in TABLE if row[3]]
    assert subjects == [], (
        f"the table now has record_event subjects {subjects}; that is a vocabulary change and it "
        "would have to argue against REMOVAL, which is already ruled and implemented"
    )
    assert len({row[0] for row in TABLE}) == len(TABLE), "a fact class is listed twice"


def test_every_row_states_which_layer_owns_it() -> None:
    """§4: the four layers are kept apart, and no row is allowed to blur them."""
    allowed_layers = {
        "Runtime telemetry",            # ≠ Guest admission request
        "Guest admission request",
        "Core durable event",           # ≠ Core EvidenceRecord
        "Core EvidenceRecord",
        "Core input",
    }
    for fact_class, layer, route, subject in TABLE:
        assert layer in allowed_layers, f"{fact_class}: layer {layer!r} is not one of the four"
        assert route, f"{fact_class}: a row with no route is an unresolved row, not a closed one"
        assert subject is False, f"{fact_class}: see test_the_admission_table_has_no_record_event_subject"


def test_runtime_event_kind_is_not_a_core_vocabulary_and_no_bridge_exists() -> None:
    """The measured gap is still there, and the *wrong* repair is still absent.

    `RuntimeEventKind` (the Runtime's own telemetry vocabulary) ∩ Core's `EventKind` = **0** was the
    original finding. That is now a *property* rather than a gap: `RuntimeEventKind` is Runtime-local by
    design, is no longer the type of any signed request field, and the rejected repairs (a bridge table,
    or a transport-side collapse onto one Core kind) remain absent.
    """
    assert _core_available(), f"Core is not present at {CORE_ROOT}"
    code = (
        "import sys, json; sys.path.insert(0, sys.argv[1]);"
        "from veritas.events import EventKind;"
        "print(json.dumps(sorted(k.value for k in EventKind)))"
    )
    core_kinds = set(json.loads(subprocess.run(
        [sys.executable, "-c", code, str(CORE_SRC)], capture_output=True, text=True, encoding="utf-8", errors="replace",
        env={**os.environ, "PYTHONPATH": str(CORE_SRC)}, timeout=180, check=True).stdout))
    runtime_kinds = {k.value for k in RuntimeEventKind}

    assert runtime_kinds & core_kinds == set(), (
        f"the two vocabularies now overlap on {runtime_kinds & core_kinds}; either someone bridged "
        "them by renaming, or Core added a kind that shadows a Runtime one"
    )
    # And `RuntimeEventKind` must not be the type of any signed request field. It is the Runtime's
    # telemetry vocabulary, not a durable vocabulary Core could validate.
    #
    # Read through the AST, not the text: this module's own history is *documented* in comments that
    # name the removed field, and a text scan reports every description of the defect as the defect.
    # That is the same reasoning `_source_assignments` uses, applied to annotations.
    offenders: list[str] = []
    for path in sorted((RUNTIME_SRC / "abi").rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"), filename=str(path))):
            if not isinstance(node, ast.AnnAssign):
                continue
            annotation = ast.unparse(node.annotation)
            if "RuntimeEventKind" in annotation:
                offenders.append(f"abi/{path.name}:{node.lineno}: {annotation}")
    assert not offenders, (
        "a signed ABI field is typed as the Runtime's telemetry vocabulary, which is a vocabulary "
        f"Core refuses: {offenders}"
    )

    # No generic mapping table exists on either side.
    for name in ("RUNTIME_TO_CORE_EVENT_KIND", "RUNTIME_TO_CORE_KIND", "KIND_MAPPING",
                 "CORE_KIND_BY_RUNTIME", "EVENT_KIND_MAP", "RUNTIME_TO_CORE",
                 "GUEST_FORBIDDEN_KINDS", "GUEST_KINDS", "ALLOWED_KINDS", "RECORDABLE_KINDS"):
        for root in (RUNTIME_SRC, CORE_SRC):
            hit = _source_assignments(root, name)
            assert not hit, f"a Runtime→Core mapping table or kind denylist appeared: {hit}"


def test_the_planted_bridge_table_is_caught() -> None:
    """§13: *"generic Runtime→Core mapping table" → RED"*, proved by planting one.

    A guard that merely does not find the thing is not evidence that it looks. Here the rejected
    repair is written into a temporary module in the Runtime's own source tree and the same scan is
    run again, expecting it to bite. `GUEST_FORBIDDEN_KINDS` is planted too, because the denylist was
    this round's *own* first attempt and its return must be as visible as a bridge table's.
    """
    target = RUNTIME_SRC / "_planted_bridge_control.py"
    assert not target.exists(), f"refusing to write over a real file: {target}"
    planted_source = (
        "RUNTIME_TO_CORE_EVENT_KIND = {k.value: k.value for k in __import__('zonghe_runtime.abi',"
        " fromlist=['RuntimeEventKind']).RuntimeEventKind}\n"
        "GUEST_FORBIDDEN_KINDS = frozenset({'CRITERION_ACCEPTED'})\n"
    )
    try:
        target.write_text(planted_source, encoding="utf-8")
        assert _source_assignments(RUNTIME_SRC, "RUNTIME_TO_CORE_EVENT_KIND"), (
            "the scan did not notice a planted Runtime→Core mapping table; the control above is "
            "not load-bearing and must be rewritten before it can be trusted"
        )
        assert _source_assignments(RUNTIME_SRC, "GUEST_FORBIDDEN_KINDS"), (
            "the scan did not notice a planted kind denylist; ABI/0.3's property is structural "
            "absence and the prototype's return must be catchable"
        )
    finally:
        target.unlink(missing_ok=True)


def _source_assignments(root: pathlib.Path, name: str) -> list[str]:
    """Module-level assignments of ``name`` under ``root``, found through the AST.

    Comments and docstrings are deliberately not searched: prose describing a defect is not the
    defect, and a scan that cannot tell them apart will be switched off the first time it cries wolf.
    """
    hits: list[str] = []
    for path in sorted(root.rglob("*.py")):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        for node in getattr(tree, "body", []):
            targets = []
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for t in targets:
                if isinstance(t, ast.Name) and t.id == name:
                    hits.append(f"{path.relative_to(root)}:{node.lineno}")
    return hits


# ======================================================================================
# 2. ABI/0.3 — the operation is structurally absent on BOTH sides
# ======================================================================================


def test_the_runtime_signed_surface_has_six_operations_and_no_record_event() -> None:
    """§2/§10: the Runtime's signed inventory is the ABI/0.4 six, on every surface at once.

    Four places must agree, and each is asserted separately because each has failed independently in
    this project's history: the `Hypercall` enum, the client protocol, the vendored schema pin, and the
    package's exports. A single missing half is how a "removal" becomes a rename.
    """
    assert {h.value for h in Hypercall} == set(SIGNED_OPERATIONS), sorted(h.value for h in Hypercall)
    assert len(Hypercall) == 6, [h.value for h in Hypercall]
    assert REMOVED_OPERATION not in {h.value for h in Hypercall}
    assert REMOVED_OPERATION not in {m for m in dir(Hypercall)}, (
        "the enum member survived the removal; a dormant member is a compatibility mode"
    )

    methods = {n for n in dir(CoreClient) if not n.startswith("_")}
    assert REMOVED_OPERATION not in methods, "CoreClient still exposes the ABI/0.2 sixth"
    assert not hasattr(CoreClient, REMOVED_OPERATION)

    from zonghe_runtime.abi.schema_pin import (
        PINNED_OPERATIONS, PINNED_PROTOCOL, PINNED_SIGNED_OPERATIONS,
    )
    assert PINNED_PROTOCOL == "ZR-ABI/0.4", PINNED_PROTOCOL
    assert list(PINNED_OPERATIONS) == sorted(SIGNED_OPERATIONS), PINNED_OPERATIONS
    assert tuple(sorted(PINNED_SIGNED_OPERATIONS)) == tuple(sorted(SIGNED_OPERATIONS))

    import zonghe_runtime.abi as abi
    assert REMOVED_OPERATION not in abi.__all__, "the package still exports the removed shape"
    for name in ("RecordEventRequest", "RecordEventResult"):
        assert not hasattr(abi, name), f"zonghe_runtime.abi still defines {name}"


def test_the_abi_0_2_inventory_is_preserved_as_history_and_used_by_nothing() -> None:
    """ABI/0.2 is evidence, not a compatibility mode. Both halves are asserted.

    Deleting the historical six would erase the record the finding is written against; letting a live
    surface grow a member from it would be the compatibility mode the owner ruling forbids.
    """
    assert HISTORICAL_HYPERCALLS_0_2 == (
        "open_run", "view", "authorize_action", "record_event", "propose_finish", "lease",
    ), "the ABI/0.2 inventory was rewritten rather than preserved"
    live = {h.value for h in Hypercall}
    assert set(HISTORICAL_HYPERCALLS_0_2) - live == {REMOVED_OPERATION}, (
        "the historical set and the live surface differ by something other than the removed sixth"
    )
    # History is not consulted: the enum is built from literals, so assert that too.
    source = (RUNTIME_SRC / "abi" / "hypercalls.py").read_text(encoding="utf-8")
    assert "HISTORICAL_HYPERCALLS_0_2" in source, "the historical record was deleted"
    # And the fixture does not implement it either.
    fakecore = (REPO_ROOT / "tests" / "fakecore" / "__init__.py").read_text(encoding="utf-8")
    assert "def record_event(" not in fakecore, (
        "FakeCore implements a signed member ABI/0.3 does not have"
    )


def test_the_planted_sixth_operation_is_caught(monkeypatch) -> None:
    """A sixth operation must be RED, proved by planting one rather than by hoping.

    With the operation gone, the *shape* of this control is a set comparison; a set comparison is only
    load-bearing if it can fail, so a member is added to a copy of the enum's value set and the same
    assertion is run. This is the control's own discrimination check, and it is the reason
    `test_the_runtime_signed_surface_has_five_operations_and_no_record_event` can be trusted.
    """
    planted = {h.value for h in Hypercall} | {REMOVED_OPERATION}
    assert planted != set(SIGNED_OPERATIONS), "the planted set was accepted; the control is vacuous"
    assert len(planted) == 7
    # And the real enum is unaffected: the plant was a copy.
    assert len(Hypercall) == 6


# ======================================================================================
# 3. The production peer holds no identifier-format heuristic (§6/§7)
# ======================================================================================


@pytest.mark.skipif(not _core_available(), reason="the Core peer is not present")
def test_the_production_peer_derives_nothing_from_core_event_id_spelling() -> None:
    """§6: `core_event_id` is opaque identity; §7: no format heuristic may remain in the peer.

    The superseded rule was `if ":" in core_event_id: criterion, _, evidence = partition(":")`, which
    measured as: `"file:app.py"` -> criterion `file`, evidence `app.py`; `"C-1::ev-1"` -> evidence
    `":ev-1"`. An identifier's punctuation was carrying the evidence model.

    **R9 C2-R0, second pass.** `core_event_id` was the `record_event` payload field, so ABI/0.3 does
    not merely leave it unread — the field does not exist. The read count was 1 while the operation was
    signed and is 0 now, which is the strongest form of this control: the input the heuristic consumed
    has left the protocol.
    """
    tree = ast.parse(PEER_MODULE.read_text(encoding="utf-8"))
    offenders: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if not (isinstance(node.func, ast.Attribute)
                and node.func.attr in ("partition", "split", "startswith", "endswith", "splitlines",
                                       "strip", "replace")):
            continue
        if "core_event_id" in ast.dump(node):
            offenders.append(f"zr_abi.py:{node.lineno}: {node.func.attr}() over core_event_id")
    assert not offenders, (
        f"the peer reads semantics out of an identifier again: {offenders}"
    )

    # The field is not read from any payload at all.
    reads = [
        node.lineno for node in ast.walk(tree)
        if isinstance(node, ast.Subscript)
        and isinstance(node.value, ast.Name) and node.value.id == "payload"
        and isinstance(node.slice, ast.Constant) and node.slice.value == "core_event_id"
    ]
    assert reads == [], (
        f"core_event_id is read from a payload at {reads}; that field belonged to the ABI/0.2 "
        "operation ABI/0.3 does not have"
    )


@pytest.mark.skipif(not _core_available(), reason="the Core peer is not present")
def test_the_peer_holds_no_second_evidence_semantics() -> None:
    """§6: one shared Core helper, consumed by both the runner and the peer -- not two rules.

    The extraction is only real if the peer *calls* the shared source. A peer that re-implements the
    matching, or that constructs `EvidenceRecord` itself, has silently become a second Core.
    """
    source = PEER_MODULE.read_text(encoding="utf-8")
    assert "evidence_resolution.bind_evidence(" in source, (
        "the peer no longer resolves locators through Core's canonical source"
    )
    assert "evidence_resolution.split_known_refs(" in source
    assert "evidence_resolution.observations_from(" in source

    tree = ast.parse(source)
    minted = [
        node.lineno for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and ((isinstance(node.func, ast.Attribute) and node.func.attr == "EvidenceRecord")
             or (isinstance(node.func, ast.Name) and node.func.id == "EvidenceRecord"))
    ]
    assert not minted, (
        f"the peer mints EvidenceRecord at {minted}; §5's measured rule is that Core mints it, from "
        "observation.tool and observation.data, and a Guest cannot submit one"
    )
    bindings = [
        kw.arg for node in ast.walk(tree) if isinstance(node, ast.Call)
        for kw in node.keywords
        if kw.arg in ("env_fingerprint", "volatility", "content_hash")
    ]
    assert not bindings, f"the peer states evidence bindings Core owns: {bindings}"


# ======================================================================================
# 4. Live controls against a real peer
# ======================================================================================


class _Peer:
    """A real `python -m veritas.zr_abi` child, spoken to over length-prefixed frames."""

    def __init__(self, meta_root: pathlib.Path, *, protocol: str | None = None,
                 schema_digest: str | None = None) -> None:
        env = {**os.environ, "PYTHONPATH": str(CORE_SRC)}
        self.schema = json.loads(subprocess.run(
            [sys.executable, "-m", "veritas.zr_abi", "--export-schema"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=180, check=True).stdout)
        self.protocol = protocol if protocol is not None else self.schema["protocol"]
        self.schema_digest = schema_digest if schema_digest is not None else self.schema["schema_digest"]
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "veritas.zr_abi", "--meta-root", str(meta_root)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        self._n = 0

    def call(self, operation: str, payload: dict, epoch: int = 0) -> dict:
        self._n += 1
        body = json.dumps({"protocol": self.protocol,
                           "schema_digest": self.schema_digest, "direction": "request",
                           "request_id": f"r-{self._n}", "operation": operation,
                           "authority_epoch": epoch, "payload": payload}).encode("utf-8")
        self.proc.stdin.write(struct.pack(">I", len(body)) + body)
        self.proc.stdin.flush()
        (length,) = struct.unpack(">I", self.proc.stdout.read(4))
        return json.loads(self.proc.stdout.read(length).decode("utf-8"))

    def call_raw(self, **overrides) -> dict:
        """Send a frame with envelope fields overridden -- the failure-matrix rows."""
        self._n += 1
        envelope = {"protocol": self.protocol, "schema_digest": self.schema_digest,
                    "direction": "request", "request_id": f"r-{self._n}",
                    "operation": "view", "authority_epoch": 0, "payload": {"what": "COUNTERS"}}
        envelope.update(overrides)
        body = json.dumps(envelope).encode("utf-8")
        self.proc.stdin.write(struct.pack(">I", len(body)) + body)
        self.proc.stdin.flush()
        (length,) = struct.unpack(">I", self.proc.stdout.read(4))
        return json.loads(self.proc.stdout.read(length).decode("utf-8"))

    def kill(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=30)


def _spec_at(meta_root: pathlib.Path, task_id: str) -> None:
    meta_root.mkdir(parents=True, exist_ok=True)
    code = (
        "import sys, pathlib; sys.path.insert(0, sys.argv[1]);"
        "from veritas.contracts import TaskSpec;"
        "s = TaskSpec.model_validate({'task_id': sys.argv[2], 'spec_version': 2,"
        " 'repo_root': sys.argv[3], 'request': 'r', 'success_conditions':"
        " [{'criterion_id': 'C-1', 'description': 'd', 'evidence_method': 'read_file'}]});"
        "pathlib.Path(sys.argv[4]).write_text(s.model_dump_json(), encoding='utf-8')"
    )
    subprocess.run([sys.executable, "-c", code, str(CORE_SRC), task_id, str(meta_root),
                    str(meta_root / "spec.json")], check=True,
                   env={**os.environ, "PYTHONPATH": str(CORE_SRC)}, timeout=180)


@pytest.fixture()
def peer(tmp_path):
    if not _core_available():
        pytest.skip(f"the Core peer is not present at {PEER_MODULE}")
    meta = tmp_path / "meta"
    _spec_at(meta, "T-BND")
    process = _Peer(meta)
    opened = process.call("open_run", {"spec_ref": "spec.json", "idempotency_key": "k1"})
    assert opened["ok"], opened
    try:
        yield process, opened["result"]["run_id"], meta
    finally:
        process.kill()


def test_the_peer_publishes_abi_0_4_with_six_operations(peer) -> None:
    """The live publication is the pinned one, and the pin is ABI/0.4."""
    from zonghe_runtime.abi.schema_pin import PINNED_SCHEMA_DIGEST, check_export

    process, _run_id, _meta = peer
    assert process.schema["protocol"] == "ZR-ABI/0.4"
    assert sorted(process.schema["operations"]) == sorted(SIGNED_OPERATIONS)
    assert process.schema["view_names"] == ["AUTHORITY", "OBLIGATIONS", "COUNTERS", "TASK_AUTHORITY"]
    assert process.schema["schema_digest"] == PINNED_SCHEMA_DIGEST, (
        "the peer's publication and the Runtime's pin disagree"
    )
    check_export(process.schema)  # raises SchemaPinMismatch on any drift


def test_no_authority_bearing_kind_is_guest_submittable(peer) -> None:
    """§13: *"authority-bearing admission member → RED"*, measured on the live boundary.

    Measured before the repair, at Core `173ae87`: every one of these was ADMITTED and became a durable
    row. `CRITERION_ACCEPTED` additionally poisoned `derive_effective_authority` for the whole task,
    because `store.authority_events` is keyed by `task_id` and the read-time guard raises rather than
    skipping -- a Guest frame could not forge the grant but could wedge every later operation.

    **The refusal is now the same single code for all seventeen, and that is the finding.** A denylist
    would have produced `FORBIDDEN_AUTHORITY_FIELD` for each name it listed; a structural absence
    produces `UNKNOWN_HYPERCALL` for every name, listed or not, because there is no operation that
    could carry one.
    """
    process, _run_id, _meta = peer
    codes = set()
    for kind in HISTORICAL_DENYLIST_MEMBERS:
        response = process.call(
            "record_event",
            {"kind": kind, "core_event_id": f"opaque-{kind}", "detail": "{}"},
        )
        assert response["ok"] is False, f"{kind} was accepted from a Guest frame: {response}"
        codes.add(response["refusal"]["reason"])
    assert codes == {"UNKNOWN_HYPERCALL"}, (
        f"the refusal varies by kind ({codes}); that would mean a kind is being read, i.e. the "
        "generic admission shape is back"
    )

    # The refusal is an answer, not a protocol failure: the stream still works, and Core's authority
    # still derives.
    counters = process.call("view", {"what": "COUNTERS"})
    assert counters["ok"], counters
    authority = process.call("view", {"what": "AUTHORITY"})
    assert authority["ok"] and authority["result"]["available"] is True, authority


def test_the_removed_operation_is_typed_unknown_and_not_a_protocol_failure(peer) -> None:
    """The ABI/0.3 contract for an unknown operation, asserted on the live boundary.

    A well-formed 0.3 frame naming `record_event` must be answered with the existing signed
    `UNKNOWN_HYPERCALL` -- not `MALFORMED_FRAME`, not a dropped connection, and not a legacy success.
    The 12-row failure matrix already asserts an unknown operation is typed; this asserts that the
    *specific* removed one lands in that row rather than somewhere more forgiving.
    """
    process, _run_id, _meta = peer
    response = process.call("record_event", {"kind": "CRITERION_ACCEPTED",
                                             "core_event_id": "opaque", "detail": "{}"})
    assert response["ok"] is False
    assert response["refusal"]["reason"] == "UNKNOWN_HYPERCALL", response
    assert "result" not in response, "a refusal must not also carry a result"
    # And with a plausible payload, too: no payload shape reaches a handler.
    response = process.call("record_event", {})
    assert response["refusal"]["reason"] == "UNKNOWN_HYPERCALL", response


def test_abi_0_2_requests_fail_closed_and_are_not_a_compatibility_mode(tmp_path) -> None:
    """ABI/0.2 is evidence, so a 0.2 frame is **refused**, not served.

    This is the control that keeps "preserved as history" from decaying into "supported for
    symmetry". The owner ruling is explicit: Integrated V1 was never released, so a compatibility mode
    would be dead code someone later mistakes for a guarantee. A 0.2 handshake is answered with
    `VERSION_MISMATCH`, and the connection survives it.
    """
    meta = tmp_path / "meta0"
    _spec_at(meta, "T-02")
    old = _Peer(meta, protocol="ZR-ABI/0.2")
    try:
        refused = old.call("open_run", {"spec_ref": "spec.json", "idempotency_key": "k1"})
        assert refused["ok"] is False, refused
        assert refused["refusal"]["reason"] == "VERSION_MISMATCH", refused
        # The connection survives, and a *correct* 0.4 frame on the same process is served.
        old.protocol = "ZR-ABI/0.4"
        accepted = old.call("open_run", {"spec_ref": "spec.json", "idempotency_key": "k1"})
        assert accepted["ok"] is True, accepted
    finally:
        old.kill()


def test_evidence_record_is_not_accepted_from_the_guest(peer) -> None:
    """§13: *"EvidenceRecord accepted directly from Guest → RED"*, and no telemetry bulk-forward loop.

    Core mints evidence. The only thing a frame may offer about proof is a *locator*, on
    `propose_finish`, which Core resolves against its own observations.
    """
    process, run_id, _meta = peer

    # No operation carries a kind, a detail, or any verifier material: `record_event` is gone, so
    # there is no payload shape to inspect for evidence fields at all. Asserted as absence.
    assert "record_event" not in process.schema["operations"], process.schema["operations"]
    for operation in SIGNED_OPERATIONS:
        fields = {f["name"] for f in process.schema["operations"][operation]["payload"]}
        for forbidden in ("evidence", "evidence_ref", "records", "content_hash", "source",
                          "kind", "detail", "core_event_id"):
            assert forbidden not in fields, (
                f"{operation} carries {forbidden!r}; verifier material must not travel on the wire"
            )

    # A claim about proof travels as a locator, and is *checked*, not stored.
    response = process.call("propose_finish", {"criterion_evidence_refs": {"C-1": ["file:nope.py"]}})
    assert response["ok"], response
    result = response["result"]
    assert "file:nope.py" in " ".join(result["residual_deficit"]), result
    assert result["verdict"] != "PASS", f"an unresolvable claim reached PASS: {result}"

    # Core's own record of bound evidence is empty: nothing the frame named became proof.
    obligations = process.call("view", {"what": "OBLIGATIONS"})["result"]
    assert obligations["projection"]["admitted_evidence"] == [], obligations

    # And no Core kind survives a telemetry bulk-forward: every Runtime kind is outside Core's
    # vocabulary, which is the measured reason forwarding was never a working design. Under 0.3 the
    # attempt is refused as an unknown operation before any vocabulary is consulted.
    forwarded = process.call("record_event", {
        "kind": RuntimeEventKind.OBSERVATION_RECORDED.value,
        "core_event_id": f"{run_id}-opaque", "detail": "{}"})
    assert forwarded["ok"] is False and forwarded["refusal"]["reason"] == "UNKNOWN_HYPERCALL", forwarded


def test_the_vendored_pin_and_the_live_peer_digest_agree() -> None:
    """§9 — Core remains canonical, and the Runtime's pin is exactly what Core published.

    Read through the pin module's own self-consistency check, so a hand-edited artifact is caught here
    as well as at connect time. The digest is read, never restated: typing it into a test would make
    the test agree with the typist rather than with Core.
    """
    if not _core_available():
        pytest.skip(f"the Core peer is not present at {PEER_MODULE}")
    from zonghe_runtime.abi.schema_pin import (
        PINNED_CORE_EXPORT_SHA256, PINNED_SCHEMA_DIGEST, verify_pinned_bytes,
    )

    verify_pinned_bytes()
    proc = subprocess.run(
        [sys.executable, "-m", "veritas.zr_abi", "--export-schema"],
        capture_output=True, timeout=180, check=True,
        env={**os.environ, "PYTHONPATH": str(CORE_SRC)})
    import hashlib
    # The archival byte pin was recorded with Windows CRLF console output.
    # Preserve every other byte of the live export while comparing that format.
    archival_bytes = proc.stdout
    if os.linesep == "\n":
        assert b"\r" not in archival_bytes
        archival_bytes = archival_bytes.replace(b"\n", b"\r\n")
    assert hashlib.sha256(archival_bytes).hexdigest() == PINNED_CORE_EXPORT_SHA256, (
        "the live export differs from the Runtime's pinned Windows export"
    )
    assert json.loads(proc.stdout)["schema_digest"] == PINNED_SCHEMA_DIGEST
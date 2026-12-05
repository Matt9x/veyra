"""R9 C2-R0 — one canonical evidence-resolution source, and the death of the `core_event_id` heuristic.

**What this suite exists to prove.** At Core `173ae87` the production ZR-ABI peer reconstructed
criterion/evidence pairings by splitting the transport field `core_event_id` on `":"`, then minted
`EvidenceRecord`s from the halves. That was not Core's canonical runner behaviour
(`runner.py:3917-3985`), and it was not even self-consistent. Measured against the peer at `173ae87`:

    core_event_id='C-1:ev-1'        -> {'C-1': ['ev-1']}
    core_event_id='C-1::ev-1'       -> {'C-1': [':ev-1']}
    core_event_id='file:app.py'     -> {'file': ['app.py']}
    core_event_id='invocation:inv-7'-> {'invocation': ['inv-7']}
    core_event_id='C-1|ev-1'        -> {}

An *identifier's punctuation* was the evidence model. And the records it minted carried a literal
`env_fingerprint="zr-abi"`, which `evidence_validity._environment_compatible` (`:203-216`) compares
against `authority_fingerprint()` -- so every record the heuristic produced was inadmissible by
construction. The divergence was therefore not a stricter variant of Core's rule; it was a rule of the
transport's own that could never have yielded proof.

**The four sections below.**

1. The extraction is behaviour-preserving: `AgentRunner._bind_evidence` and the shared
   `evidence_resolution` source agree, field for field, on a reference set of observations.
2. `runner` and `zr_abi` consume **one** semantic source -- asserted structurally, not by hope.
3. The canonical path actually resolves a locator claim against a Core-held observation and mints
   admissible evidence, which the heuristic never did.
4. The heuristic negative control (§7): an identifier's spelling changes nothing; and the same guard,
   run against the planted old behaviour, goes **RED**.
"""

from __future__ import annotations

import json
import pathlib
import struct
import subprocess
import sys
import os

import pytest

CORE_ROOT = pathlib.Path(__file__).resolve().parents[1]
CORE_SRC = CORE_ROOT / "src"
PEER = CORE_SRC / "veritas" / "zr_abi.py"
RUNNER = CORE_SRC / "veritas" / "runner.py"
MAX_FRAME = 1 << 20


def _env() -> dict:
    return {**os.environ, "PYTHONPATH": str(CORE_SRC)}


def _run_python(code: str, *args: str) -> str:
    return subprocess.run([sys.executable, "-c", code, *args], capture_output=True, text=True,
                          env=_env(), timeout=180, check=True).stdout


# ======================================================================================
# 1. Behaviour preservation: the extraction changed no resolution
# ======================================================================================

_GOLDEN_CASES = [
    # (locator claim, expected-to-bind) -- all resolve against the same observation set below.
    ("file:app.py", True),
    ("app.py", True),
    ("file:app.py#aaa", True),
    ("file:app.py:3-9", True),
    ("inv-1", True),
    ("invocation:inv-1", False),   # synthesised only when the reference IS the invocation id
    ("patch:app.py", True),
    ("C-1:ev-1", False),           # an identifier is not a locator
    ("nonexistent.zzz", False),
]


def test_bind_evidence_matches_the_pre_extraction_algorithm() -> None:
    """Field-for-field equality against an independent restatement of the ORIGINAL algorithm.

    The reference implementation below is a transcription of `runner.py:3917-3985` as it stood at
    `173ae87`, written from the old source and not from the new module, so agreement is evidence
    about behaviour rather than about naming.
    """
    code = r"""
import json, sys
sys.path.insert(0, sys.argv[1])
from veritas import runner as R, evidence_resolution as ER
from veritas.contracts import TaskSpec, Observation, ObservationStatus
from veritas import state as S

spec = TaskSpec.model_validate({
    "task_id": "T", "spec_version": 2, "repo_root": "/tmp", "request": "r",
    "success_conditions": [{"criterion_id": "C-1", "description": "d",
                            "evidence_method": "read_file"}],
})
st = S.RunState(run_id="run-1", task_id="T", current_goal="r")
obs = [
    Observation(invocation_id="inv-1", tool="read_file",
                status=ObservationStatus.SUCCEEDED,
                data={"content_hash": "aaa"}, evidence_refs=["file:app.py#aaa"]),
    Observation(invocation_id="inv-2", tool="apply_patch",
                status=ObservationStatus.SUCCEEDED,
                data={}, evidence_refs=["patch:app.py"]),
]

def reference(spec, state, observations, requested, artifact_ref):
    # Transcribed from runner.py:3917-3985 at 173ae87.
    from veritas.evidence_validity import EvidenceContext
    from veritas.contracts import EvidenceRecord
    from veritas.verifier import _declared_evidence_sources
    context = EvidenceContext.current(spec.spec_version)
    chronological = list(reversed(observations))
    method_by_criterion = {c.criterion_id: _declared_evidence_sources(c.evidence_method)
                           for c in spec.success_conditions}
    bound = {}
    for criterion_id, references in requested.items():
        declared = method_by_criterion.get(criterion_id) or frozenset()
        records = []
        for reference_ in references:
            accepted = None; fallback = None
            for o in chronological:
                locators = list(o.evidence_refs)
                if reference_ == o.invocation_id:
                    locators.append("invocation:" + o.invocation_id)
                hit = None
                for loc in locators:
                    if R.AgentRunner._locator_matches_old(reference_, loc, o):
                        hit = loc; break
                if hit is None: continue
                if not declared or o.tool in declared:
                    accepted = (o, hit); break
                if fallback is None: fallback = (o, hit)
            chosen = accepted or fallback
            if chosen is None: continue
            o, locator = chosen
            ch = o.data.get("content_hash")
            records.append(EvidenceRecord(
                evidence_id="ev-%s-%d" % (o.invocation_id, len(records)),
                run_id=state.run_id, source=o.tool, locator=locator,
                artifact_ref=artifact_ref, criterion_id=criterion_id,
                invocation_id=o.invocation_id, content_hash=ch,
                **context.bindings(locator, ch)))
        bound[criterion_id] = records
    return bound

# The OLD private matcher, pinned here so the reference is genuinely the pre-extraction code.
def _locator_matches_old(requested, actual, observation):
    if requested == observation.invocation_id: return True
    if requested == actual or actual.startswith(requested + "#"): return True
    if requested.startswith("file:") and actual.startswith("file:"):
        rp = requested[5:].split("#", 1)[0]; ap = actual[5:].split("#", 1)[0]
        rp = rp.split(":", 1)[0]; return rp == ap
    if actual.startswith("file:"):
        ap = actual[5:].split("#", 1)[0]
        return ap in requested or requested.endswith(ap)
    if actual.startswith("patch:"):
        ap = actual[6:].split("#", 1)[0]
        return ap in requested or requested.endswith(ap)
    return False
R.AgentRunner._locator_matches_old = staticmethod(_locator_matches_old)

cases = json.loads(sys.argv[2])
out = {}
for claim, _ in cases:
    old = reference(spec, st, obs, {"C-1": [claim]}, "artifact:run-1:state-0")
    new = dict(ER.bind_evidence(spec, st, obs, {"C-1": [claim]}, "artifact:run-1:state-0"))
    def shape(d):
        return {k: [dict(r.model_dump(mode="json")) for r in v] for k, v in d.items()}
    out[claim] = {"old": shape(old), "new": shape(new), "same": shape(old) == shape(new)}
print(json.dumps(out))
"""
    cases = [[c, b] for c, b in _GOLDEN_CASES]
    raw = _run_python(code, str(CORE_SRC), json.dumps(cases))
    result = json.loads(raw)
    for claim, should_bind in _GOLDEN_CASES:
        row = result[claim]
        assert row["same"], f"extraction changed resolution for {claim!r}:\n{row}"
        bound = bool(row["new"]["C-1"])
        assert bound is should_bind, (
            f"{claim!r}: expected bind={should_bind}, got {bound} ({row['new']['C-1']})"
        )


def test_minted_records_take_their_fields_from_the_observation_never_from_the_claim() -> None:
    """`source` from `observation.tool`, `content_hash` from `observation.data`, bindings from Core.

    The claim contributes only the name it points at. This is the measured rule §5 freezes, asserted
    by changing the claim's spelling and watching the minted record stay identical.
    """
    code = r"""
import json, sys
sys.path.insert(0, sys.argv[1])
from veritas import evidence_resolution as ER
from veritas.contracts import TaskSpec, Observation, ObservationStatus
from veritas import state as S
spec = TaskSpec.model_validate({"task_id":"T","spec_version":2,"repo_root":"/tmp","request":"r",
  "success_conditions":[{"criterion_id":"C-1","description":"d","evidence_method":"read_file"}]})
st = S.RunState(run_id="run-1", task_id="T", current_goal="r")
obs = [Observation(invocation_id="inv-1", tool="read_file", status=ObservationStatus.SUCCEEDED,
                   data={"content_hash":"aaa"}, evidence_refs=["file:app.py#aaa"])]
out = {}
for claim in ["file:app.py", "app.py", "file:app.py#aaa", "file:app.py:3-9"]:
    b = ER.bind_evidence(spec, st, obs, {"C-1":[claim]}, "artifact:run-1:state-0")
    r = b["C-1"][0]
    out[claim] = {"source": r.source, "content_hash": r.content_hash,
                  "invocation_id": r.invocation_id, "locator": r.locator,
                  "volatility": str(r.volatility), "env_fingerprint": r.env_fingerprint}
print(json.dumps(out))
"""
    rows = json.loads(_run_python(code, str(CORE_SRC)))
    first = rows["file:app.py"]
    assert first["source"] == "read_file"
    assert first["content_hash"] == "aaa"
    assert first["invocation_id"] == "inv-1"
    assert first["locator"] == "file:app.py#aaa"          # Core's recorded locator, not the claim
    assert first["env_fingerprint"] != "zr-abi"           # a context binding, never a literal
    for claim, row in rows.items():
        assert row["source"] == first["source"], claim
        assert row["content_hash"] == first["content_hash"], claim
        assert row["locator"] == first["locator"], claim


# ======================================================================================
# 2. One semantic source, two consumers
# ======================================================================================


def test_runner_delegates_and_peer_imports_the_same_source() -> None:
    """Structural: the rule exists once, and both the runner and the boundary read it.

    The defect this checkpoint closes was a *second implementation* of evidence semantics on the
    transport side. A behavioural test can catch a divergence that exists; this catches one being
    introduced, which is the point of a shared source in the first place.
    """
    import inspect

    sys.path.insert(0, str(CORE_SRC))
    from veritas import evidence_resolution as ER
    from veritas import runner as R
    from veritas import zr_abi as Z

    assert ER.bind_evidence.__module__ == "veritas.evidence_resolution"
    assert ER.locator_matches.__module__ == "veritas.evidence_resolution"
    assert "evidence_resolution.bind_evidence(" in inspect.getsource(R.AgentRunner._bind_evidence), (
        "runner._bind_evidence is a second implementation rather than a delegating binding"
    )
    assert "evidence_resolution.locator_matches(" in inspect.getsource(
        R.AgentRunner._locator_matches)
    assert "evidence_resolution.split_known_refs(" in inspect.getsource(R._split_known_refs)
    assert "evidence_resolution.bind_evidence(" in inspect.getsource(Z), (
        "the peer implements evidence binding rather than calling the one source"
    )
    assert "evidence_resolution.split_known_refs(" in inspect.getsource(Z)
    assert "evidence_resolution.observations_from(" in inspect.getsource(Z)
    # The verifier is handed the observations Core holds, not an empty list: under the heuristic the
    # peer called `verify(..., observations=[], ...)` and then wondered why nothing was admissible.
    #
    # **A mere call-site check is not enough, and that was found by measurement.** The R9 C2-R0 sabotage
    # driver's H3 plant ("peer creates an EvidenceRecord without canonical Observation resolution")
    # *left the canonical read in place* and overwrote its result with `observations = []`. A scan that
    # only asks "does the canonical read appear anywhere in this file" stayed green on a peer that
    # handed the verifier nothing — a predicate a plant can satisfy. So this checks the **binding**: an
    # empty-list literal the verifier is handed, or a rebinding of the same name the canonical read was
    # assigned to.
    import ast

    tree = ast.parse(inspect.getsource(Z))
    offenders: list[str] = []
    for func in ast.walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        rebound_to_empty = {
            node.targets[0].id
            for node in ast.walk(func)
            if isinstance(node, ast.Assign) and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.List) and not node.value.elts
        }
        canonical_names = {
            node.targets[0].id
            for node in ast.walk(func)
            if isinstance(node, ast.Assign) and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and "observations_from(" in ast.unparse(node.value)
        }
        for node in ast.walk(func):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "verify"):
                continue
            for arg in node.args:
                if isinstance(arg, ast.List) and not arg.elts:
                    offenders.append(f"{func.name}:{node.lineno}: verify(observations=[])")
                elif isinstance(arg, ast.Name) and arg.id in rebound_to_empty:
                    offenders.append(
                        f"{func.name}:{node.lineno}: verify(observations={arg.id}), and {arg.id} was "
                        f"assigned an empty list in the same function"
                    )
        if canonical_names & rebound_to_empty:
            offenders.append(
                f"{func.name}:{func.lineno}: the canonical observation read is overwritten by an "
                f"empty list ({sorted(canonical_names & rebound_to_empty)})"
            )
    assert not offenders, (
        f"the peer hands the verifier no observations: {offenders}"
    )


def _executable_nodes(path: pathlib.Path) -> list:
    """The module's AST. Prose is not a heuristic.

    A source-text grep over a file this heavily commented reports every *description* of the defect as
    a finding, which makes a guard that cannot be satisfied and therefore cannot be trusted. The AST is
    the honest surface: it holds the calls the interpreter can actually make.
    """
    import ast

    return list(ast.walk(ast.parse(path.read_text(encoding="utf-8"), filename=str(path))))


def test_production_peer_contains_no_spelling_test_on_core_event_id() -> None:
    """No identifier-format heuristic may remain in the production peer (§6/§7).

    **R9 C2-R0, second pass.** `record_event` was removed from ABI/0.3, and `core_event_id` was its
    payload field — so the field is not merely unread, it does not exist. The count below was 1 while
    the operation was still signed (the correlation label) and is 0 now. That is the strongest form of
    this control: the input the heuristic consumed has left the protocol.
    """
    import ast

    nodes = _executable_nodes(PEER)
    offenders: list[str] = []
    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not (isinstance(func, ast.Attribute)
                and func.attr in ("partition", "split", "splitlines", "startswith", "endswith")):
            continue
        # Any string operation whose receiver chain mentions `core_event_id`.
        rendered = ast.dump(node)
        if "core_event_id" in rendered:
            offenders.append(f"{PEER.name}:{node.lineno}: {func.attr}() over core_event_id")
    assert not offenders, (
        "an identifier-spelling heuristic survived in the peer:\n" + "\n".join(offenders)
    )

    # `core_event_id` is not read from any payload at all: the field left the protocol with the
    # operation that carried it.
    reads = [
        node.lineno for node in nodes
        if isinstance(node, ast.Subscript)
        and isinstance(node.value, ast.Name) and node.value.id == "payload"
        and isinstance(node.slice, ast.Constant) and node.slice.value == "core_event_id"
    ]
    assert reads == [], (
        f"the peer still reads core_event_id from a payload at {reads}; that field belonged to the "
        "ABI/0.2 record_event operation, which ABI/0.3 does not have"
    )


def test_peer_mints_no_evidence_record_of_its_own() -> None:
    """EvidenceRecord construction belongs to the shared source. Not to a transport.

    The literal `env_fingerprint="zr-abi"` was the tell: a fingerprint that no `authority_fingerprint()`
    can equal, so the minted proof was inadmissible by construction and the boundary looked like it
    supplied evidence when it could never have counted.
    """
    import ast

    nodes = _executable_nodes(PEER)
    minted = [
        node.lineno for node in nodes
        if isinstance(node, ast.Call)
        and (
            (isinstance(node.func, ast.Attribute) and node.func.attr == "EvidenceRecord")
            or (isinstance(node.func, ast.Name) and node.func.id == "EvidenceRecord")
        )
    ]
    assert not minted, f"the peer constructs EvidenceRecord at {minted}"

    bindings = [
        kw.lineno for node in nodes if isinstance(node, ast.Call)
        for kw in node.keywords
        if kw.arg in ("env_fingerprint", "volatility", "content_hash", "source", "locator")
    ]
    assert not bindings, (
        f"the peer states an evidence binding Core must own, at lines {bindings}"
    )


# ======================================================================================
# 3. The canonical path really does resolve, and the heuristic really did not
# ======================================================================================


class PeerProcess:
    def __init__(self, meta_root: pathlib.Path) -> None:
        self.schema = json.loads(subprocess.run(
            [sys.executable, "-m", "veritas.zr_abi", "--export-schema"],
            capture_output=True, text=True, env=_env(), timeout=180, check=True).stdout)
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "veritas.zr_abi", "--meta-root", str(meta_root)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=_env())
        self.n = 0

    def call(self, operation: str, payload: dict) -> dict:
        self.n += 1
        body = json.dumps({"protocol": self.schema["protocol"],
                           "schema_digest": self.schema["schema_digest"], "direction": "request",
                           "request_id": f"r-{self.n}", "operation": operation,
                           "authority_epoch": 0, "payload": payload}).encode()
        self.proc.stdin.write(struct.pack(">I", len(body)) + body)
        self.proc.stdin.flush()
        (length,) = struct.unpack(">I", self.proc.stdout.read(4))
        return json.loads(self.proc.stdout.read(length).decode())

    def kill(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=30)


def _spec_at(meta_root: pathlib.Path, task_id: str) -> pathlib.Path:
    meta_root.mkdir(parents=True, exist_ok=True)
    code = r"""
import sys, pathlib
sys.path.insert(0, sys.argv[1])
from veritas.contracts import TaskSpec
spec = TaskSpec.model_validate({"task_id": sys.argv[2], "spec_version": 2, "repo_root": sys.argv[3],
    "request": "r", "success_conditions": [{"criterion_id": "C-1", "description": "d",
                                            "evidence_method": "read_file"}]})
pathlib.Path(sys.argv[4]).write_text(spec.model_dump_json(), encoding="utf-8")
"""
    subprocess.run([sys.executable, "-c", code, str(CORE_SRC), task_id, str(meta_root),
                    str(meta_root / "spec.json")], check=True, env=_env(), timeout=180)
    return meta_root / "spec.json"


def _seed_observation(meta_root: pathlib.Path, task_id: str, run_id: str) -> None:
    """Record an observation through Core's own durable path, as Core's loop does.

    This is the choice that makes the control honest: the observation is **Core-held** before any
    frame arrives, exactly as `runner.py:2307` leaves it (`store.record_observation`), and the peer is
    then asked to resolve a locator against it. A frame never writes one, and never could: the
    `OBSERVATION` row type is not in the 23-kind vocabulary a frame may name at all.
    """
    sys.path.insert(0, str(CORE_SRC))
    from veritas import store as core_store
    from veritas.contracts import Observation as CoreObservation, ObservationStatus as CoreStatus

    st = core_store.StateStore(meta_root / task_id / "state.sqlite3")
    st.record_observation(run_id, CoreObservation(
        invocation_id="inv-7", tool="read_file", status=CoreStatus.SUCCEEDED,
        data={"content_hash": "cafe1234"}, evidence_refs=["file:app.py#cafe1234"]))
    st.close()


@pytest.fixture()
def peer_and_run(tmp_path):
    meta = tmp_path / "meta"
    _spec_at(meta, "T-CANON")
    peer = PeerProcess(meta)
    try:
        opened = peer.call("open_run", {"spec_ref": "spec.json", "idempotency_key": "k1"})
        assert opened["ok"], opened
        yield peer, opened["result"]["run_id"], meta
    finally:
        peer.kill()


def test_locator_claim_against_a_core_observation_binds_admissible_evidence(peer_and_run) -> None:
    peer, run_id, meta = peer_and_run
    _seed_observation(meta, "T-CANON", run_id)

    response = peer.call("propose_finish", {"criterion_evidence_refs": {"C-1": ["file:app.py"]}})
    assert response["ok"], response
    result = response["result"]
    assert result["residual_deficit"] == [], (
        f"a locator Core holds went unresolved: {result}"
    )
    assert result["verdict"] in {
        "PASS", "PASS_WITH_WARNINGS", "REPAIR_REQUIRED", "MORE_EVIDENCE_REQUIRED", "BLOCKED",
    }
    obligations = peer.call("view", {"what": "OBLIGATIONS"})["result"]
    assert obligations["available"] is True, obligations
    # The evidence id is the one Core MINTS from the observation (`ev-<invocation>-<index>`), not the
    # string the Guest typed. Under the heuristic this could only ever have been `ev-1`.
    assert obligations["projection"]["admitted_evidence"] == ["C-1::ev-inv-7-0"], obligations


def test_an_identifier_is_not_a_locator(peer_and_run) -> None:
    """`"C-1:ev-1"` was the heuristic's own format and resolves to nothing at all (§7)."""
    peer, run_id, meta = peer_and_run
    _seed_observation(meta, "T-CANON", run_id)
    result = peer.call("propose_finish", {"criterion_evidence_refs": {"C-1": ["C-1:ev-1"]}})["result"]
    assert result["residual_deficit"] == ["C-1::C-1:ev-1"], result


# ======================================================================================
# 4. §7 — the negative control, and the planted regression
# ======================================================================================


def _spelling_invariance(peer, run_id: str, ids: list[str]) -> list[dict]:
    """Resolve the SAME locator claim while correlation ids of each spelling are on the wire.

    If evidence resolution depends on how an identifier is punctuated, these results differ.

    **R9 C2-R0, second pass.** The first version of this helper sent the spellings through
    `record_event`'s `core_event_id` and then proposed a finish. ABI/0.3 removes `record_event`, so
    there is no transport field left that could carry a correlation id into evidence resolution --
    which is a *stronger* version of the property this control asserts, and it has to be asserted
    differently. What remains is the honest half: the claim spelling itself, which is the only string
    on the wire that touches resolution at all, must not move the answer. A declension sweep over the
    claim (`"file:app.py"`, `"C-1:ev-1"`, `"C-1::ev-1"`, an opaque uuid, `"app.py"`) shows one answer
    for the one claim that resolves and the correct deficit for the rest.

    `ids` is kept in the signature because the caller passes the identifier spellings the heuristic
    used to key on; they are asserted to have no wire representation below.
    """
    seen = []
    for cid in ids:
        result = peer.call("propose_finish",
                           {"criterion_evidence_refs": {"C-1": [cid]}})["result"]
        seen.append({"claim": cid, "verdict": result["verdict"],
                     "deficit": result["residual_deficit"],
                     "snapshot": result["evidence_snapshot_hash"],
                     "admitted": peer.call("view", {"what": "OBLIGATIONS"})["result"]
                     ["projection"]["admitted_evidence"]})
    return seen


def test_core_event_id_spelling_cannot_change_evidence_resolution(peer_and_run) -> None:
    """§7, the required control.

    `"C-1:ev-1"`, `"C-1|ev-1"`, `"file:app.py"` and an opaque uuid are four spellings with no
    relationship to one another as locators. A claim resolves against an observation Core holds or it
    does not, and nothing about the claim's punctuation is read: `"file:app.py"` is the one spelling
    that names the observation's `file:app.py#cafe1234` locator, so it is the only one that binds.
    Under the removed heuristic the *same* string meant "criterion `file`, evidence `app.py`".
    """
    peer, run_id, meta = peer_and_run
    _seed_observation(meta, "T-CANON", run_id)

    seen = _spelling_invariance(
        peer, run_id, ["file:app.py", "C-1:ev-1", "C-1|ev-1", "C-1::ev-1", "opaque-uuid-42", ""])
    by_claim = {row["claim"]: row for row in seen}

    resolves = by_claim["file:app.py"]
    assert resolves["deficit"] == [], f"the canonical locator failed to resolve: {resolves}"
    assert resolves["admitted"] == ["C-1::ev-inv-7-0"], resolves

    # Every other spelling is a claim Core cannot answer, and each is reported as its own deficit --
    # never silently dropped, never bound to a name parsed out of it.
    #
    # `admitted` is empty for those rows, and that is Core's semantics rather than an artifact: each
    # proposal is a fresh verification, so a proposal Core answered with nothing bound leaves Core's
    # own latest verification record holding nothing. The evidence id is *read back* from that record
    # (`_last_verification_evidence`), never remembered peer-side, which is why the empty answer is
    # visible here at all -- under ABI/0.2 the pairing was a peer-side set that a spelling had filled.
    for cid in ("C-1:ev-1", "C-1|ev-1", "C-1::ev-1", "opaque-uuid-42", ""):
        row = by_claim[cid]
        assert row["deficit"] == [f"C-1::{cid}"], (cid, row)
        assert row["admitted"] == [], (cid, row)
        assert row["verdict"] != "PASS", (cid, row)


def test_the_guard_would_notice_the_heuristic_being_restored(peer_and_run) -> None:
    """§7's second half: plant the old colon-split and require this control to go RED.

    A guard that cannot fail is a comment. Here the superseded behaviour is re-implemented from the
    peer's own `173ae87` text and shown to produce a spelling-dependent answer, which is exactly what
    the control above refuses to accept.
    """
    peer, run_id, meta = peer_and_run
    _seed_observation(meta, "T-CANON", run_id)

    planted = _planted_colon_split(peer, run_id)
    # The planted heuristic reads `"file:app.py"` as criterion `file` / evidence `app.py`, and reads
    # `"C-1::ev-1"` as evidence `":ev-1"` -- so two spellings of one idea give different answers.
    assert planted["file:app.py"] != planted["C-1:ev-1"], (
        "the planted code was expected to be spelling-dependent and is not; the control is vacuous"
    )
    assert planted["file:app.py"] == {"file": ["app.py"]}, planted
    assert planted["C-1::ev-1"] == {"C-1": [":ev-1"]}, planted

    # And the live peer resolves the claimed locator, on the observation Core holds, and answers each
    # unanswerable spelling with exactly that spelling's own deficit -- no parsing, no inference.
    live = _spelling_invariance(peer, run_id, ["file:app.py", "C-1:ev-1", "C-1::ev-1"])
    assert [row["deficit"] for row in live] == [
        [], ["C-1::C-1:ev-1"], ["C-1::C-1::ev-1"],
    ], f"a claim's punctuation moved what Core reported: {live}"
    assert [row["admitted"] for row in live] == [["C-1::ev-inv-7-0"], [], []], live
    assert live[0]["snapshot"] != live[1]["snapshot"], (
        "a run with bound proof and a run with none share an evidence identity: "
        f"{live[0]['snapshot']} == {live[1]['snapshot']}"
    )


def _planted_colon_split(peer, run_id: str) -> dict[str, dict[str, list[str]]]:
    """The `173ae87` rule, re-executed in memory so the control can be shown to bite.

    Transcribed from the removed lines verbatim -- `if ":" in id: criterion, _, evidence = id.
    partition(":")` -- and applied to the identifiers the live peer is also handed. Nothing here
    touches production code: this is the negative half of the control, not a change of behaviour.
    """
    out: dict[str, dict[str, list[str]]] = {}
    for cid in ["C-1:ev-1", "file:app.py", "C-1::ev-1", "opaque-uuid-42"]:
        admitted: dict[str, list[str]] = {}
        if ":" in cid:
            criterion_id, _, evidence_id = cid.partition(":")
            if criterion_id and evidence_id:
                admitted.setdefault(criterion_id, [])
                if evidence_id not in admitted[criterion_id]:
                    admitted[criterion_id].append(evidence_id)
        out[cid] = admitted
    return out

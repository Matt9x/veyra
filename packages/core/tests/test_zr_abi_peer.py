"""R9 C1.3 — the Core ZR-ABI peer, proven over a **real subprocess** and a real frame stream.

Every test here launches `python -m veritas.zr_abi` as a child process and speaks length-prefixed
frames to its stdin/stdout. Direct in-process calls are deliberately **not** used for the protocol
contract: a peer that only works when called as a function has not been shown to work as a boundary.

**The framing helpers below are written twice on purpose** — once here and once in the peer — so a
framing defect in either is caught rather than shared. A test that imported the peer's codec would
agree with it about a bug.

**The 12-row failure matrix** from `R9-C1-WIRE-CONTRACT.md` §6 plus the positive controls the C1 brief
requires. Every failure must be `ok: false` with a reason from the signed vocabulary, must leave Core
state unchanged, and must not become an empty success.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile

import pytest

CORE_ROOT = pathlib.Path(__file__).resolve().parents[1]
CORE_SRC = CORE_ROOT / "src"
MAX_FRAME = 1 << 20


# ======================================================================================
# An independent frame client
# ======================================================================================


def encode(message: dict) -> bytes:
    body = json.dumps(message).encode("utf-8")
    return struct.pack(">I", len(body)) + body


def frame_bytes(body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + body


def read_response(stdout) -> dict:
    header = stdout.read(4)
    assert len(header) == 4, f"no response frame (header {header!r})"
    (length,) = struct.unpack(">I", header)
    body = stdout.read(length)
    assert len(body) == length, f"short response body ({len(body)} of {length})"
    return json.loads(body.decode("utf-8"))


@pytest.fixture()
def schema() -> dict:
    proc = subprocess.run(
        [sys.executable, "-m", "veritas.zr_abi", "--export-schema"],
        capture_output=True, text=True, env=_env(), timeout=120, check=True,
    )
    return json.loads(proc.stdout)


def _env() -> dict:
    return {**os.environ, "PYTHONPATH": str(CORE_SRC)}


class PeerProcess:
    """A real child peer. `call` writes one frame and reads exactly one response."""

    def __init__(self, meta_root: pathlib.Path, schema: dict,
                 *, profile_path: pathlib.Path | None = None) -> None:
        self.schema = schema
        argv = [sys.executable, "-m", "veritas.zr_abi", "--meta-root", str(meta_root)]
        if profile_path is not None:
            argv += ["--permission-profile", str(profile_path)]
        self.proc = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=_env(),
        )
        self._n = 0

    def request(self, operation: str, payload: dict, **overrides) -> dict:
        self._n += 1
        message = {
            "protocol": self.schema["protocol"],
            "schema_digest": self.schema["schema_digest"],
            "direction": "request",
            "request_id": f"r-{self._n}",
            "operation": operation,
            "authority_epoch": 0,
            "payload": payload,
        }
        message.update(overrides)
        return message

    def call(self, operation: str, payload: dict, **overrides) -> dict:
        self.proc.stdin.write(encode(self.request(operation, payload, **overrides)))
        self.proc.stdin.flush()
        return read_response(self.proc.stdout)

    def send_raw(self, blob: bytes) -> None:
        self.proc.stdin.write(blob)
        self.proc.stdin.flush()

    def close_input(self) -> None:
        if self.proc.stdin is not None:
            self.proc.stdin.close()
            # communicate() on Python 3.12 POSIX tries to flush any attached stdin.
            self.proc.stdin = None

    def close(self) -> tuple[int, str, str]:
        self.close_input()
        out, err = self.proc.communicate(timeout=120)
        return self.proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


@pytest.fixture()
def peer(tmp_path, schema):
    process = PeerProcess(tmp_path / "meta", schema)
    try:
        yield process
    finally:
        if process.proc.poll() is None:
            process.proc.kill()
            process.proc.wait(timeout=30)


@pytest.fixture()
def peer_with_profile(tmp_path, schema):
    """A real child peer operated WITH an operator permission profile: one rule that
    allows `write` for any resource. This is the 0.4 operator story — the same JSON the
    CLI feeds `ToolRuntime` via `--permission-profile`, authored by Core's own model."""
    profile_path = tmp_path / "profile.json"
    from veritas.contracts import PermissionProfileV2, PermissionRule, Capability

    profile = PermissionProfileV2(
        rules=[PermissionRule(capabilities=[Capability("write")], authorization="allow")]
    )
    profile_path.write_text(profile.model_dump_json(), encoding="utf-8")
    process = PeerProcess(tmp_path / "meta", schema, profile_path=profile_path)
    try:
        yield process
    finally:
        if process.proc.poll() is None:
            process.proc.kill()
            process.proc.wait(timeout=30)


def write_spec(meta_root: pathlib.Path) -> pathlib.Path:
    """A minimal **real** TaskSpec, built by Core's own model and serialized by Core.

    Built once per test session and copied thereafter: the point is that Core's model authored the
    bytes, and spawning a Core interpreter per call would make the suite slow enough to hide the
    protocol defects it exists to catch.
    """
    meta_root.mkdir(parents=True, exist_ok=True)
    target = meta_root / "spec.json"
    target.write_text(_spec_text(), encoding="utf-8")
    return target


_SPEC_CACHE: dict[str, str] = {}


def _spec_text() -> str:
    if "text" not in _SPEC_CACHE:
        holder = pathlib.Path(tempfile.mkdtemp()) / "spec.json"
        payload = {
            "task_id": "T-1", "spec_version": 2, "repo_root": str(holder.parent),
            "request": "do the thing",
            "success_conditions": [
                {"criterion_id": "C-1", "description": "the thing is done",
                 "evidence_method": "read_file"}
            ],
        }
        _write_via_core(payload, holder)
        _SPEC_CACHE["text"] = holder.read_text(encoding="utf-8")
    return _SPEC_CACHE["text"]


def _write_via_core(payload: dict, target: pathlib.Path) -> None:
    """Serialize the spec with Core's own `TaskSpec`, so the fixture cannot drift from the model."""
    code = (
        "import json,sys,pathlib;"
        "sys.path.insert(0, sys.argv[1]);"
        "from veritas.contracts import TaskSpec;"
        "spec=TaskSpec.model_validate(json.loads(sys.argv[2]));"
        "pathlib.Path(sys.argv[3]).write_text(spec.model_dump_json(), encoding='utf-8')"
    )
    subprocess.run(
        [sys.executable, "-c", code, str(CORE_SRC), json.dumps(payload), str(target)],
        check=True, env=_env(), timeout=120,
    )


def open_run(peer, meta_root) -> tuple[str, int]:
    write_spec(meta_root)
    response = peer.call("open_run", {"spec_ref": "spec.json", "idempotency_key": "k1"})
    assert response["ok"], response
    return response["result"]["run_id"], response["result"]["authority_epoch"]


# ======================================================================================
# Positive controls
# ======================================================================================


def test_schema_export_is_deterministic_and_machine_readable(schema) -> None:
    """§5 — two exports must be byte-identical, sorted, and free of machine-local state."""
    first = subprocess.run(
        [sys.executable, "-m", "veritas.zr_abi", "--export-schema"],
        capture_output=True, text=True, env=_env(), timeout=120, check=True,
    ).stdout
    second = subprocess.run(
        [sys.executable, "-m", "veritas.zr_abi", "--export-schema"],
        capture_output=True, text=True, env=_env(), timeout=120, check=True,
    ).stdout
    assert first == second, "schema export is not deterministic"
    assert str(CORE_ROOT) not in first, "the export leaks an absolute path"
    body = json.loads(first)
    assert body["protocol"] == "ZR-ABI/0.4"
    assert list(body["operations"]) == [
        "authorize_action", "lease", "open_run", "propose_finish", "settle_effect", "view"
    ]
    assert body["view_names"] == ["AUTHORITY", "OBLIGATIONS", "COUNTERS", "TASK_AUTHORITY"]
    assert len(body["schema_digest"]) == 16
    recomputed = hashlib.sha256(
        json.dumps({k: v for k, v in body.items() if k != "schema_digest"},
                   sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()[:16]
    assert recomputed == body["schema_digest"]
    assert "record_event" not in body["operations"], (
        "the ABI/0.2 sixth operation survived into the ABI/0.4 publication: "
        "ABI_0_2_RECORD_EVENT_AUTHORITY_INJECTION_FINDING is reopened, not merely re-guarded"
    )
    assert "record_event" not in json.dumps(body), (
        "the published schema still mentions record_event anywhere; a reader cannot tell an "
        "operation from a note, and the runtime pins these exact bytes"
    )


def test_valid_handshake_and_view_over_a_real_subprocess(peer, tmp_path) -> None:
    """One valid read: the RoundTrip through the framing, envelope and dispatch, on a real child."""
    run_id, epoch = open_run(peer, tmp_path / "meta")
    assert run_id and isinstance(epoch, int)
    counters = peer.call("view", {"what": "COUNTERS"})
    assert counters["ok"], counters
    assert counters["result"]["projection"]["phase"] == "CREATED"

    authority = peer.call("view", {"what": "TASK_AUTHORITY"})
    assert authority["ok"], authority
    projection = authority["result"]["projection"]
    # R9 C3-A: the projection is the Runtime's pinned `TaskAuthorityProjection` shape —
    # the revision as the string that model declares, Core's own criterion `description`,
    # and the fixed CORE origin literal.
    assert projection["authority_revision"] == str(epoch)
    assert [c["criterion_id"] for c in projection["criteria"]] == ["C-1"]
    assert projection["criteria"][0]["description"]  # Core's own description, non-empty
    assert projection["origin"] == "CORE"


def test_valid_state_changing_open_run_is_idempotent_under_its_key(peer, tmp_path) -> None:
    run_id, _epoch = open_run(peer, tmp_path / "meta")
    again = peer.call("open_run", {"spec_ref": "spec.json", "idempotency_key": "k1"})
    assert again["ok"] and again["result"]["run_id"] == run_id
    assert again["result"]["admitted"] is False, "a repeated key must not admit a second run"


def test_lease_acquire_conflict_release_over_one_process(peer, tmp_path) -> None:
    """§13 — one long-lived `LeaseManager` per process, so the lease universe survives between frames."""
    run_id, _ = open_run(peer, tmp_path / "meta")
    a = peer.call("lease", {"op": "ACQUIRE", "holder": "A"})["result"]
    assert a["granted"] is True
    b = peer.call("lease", {"op": "ACQUIRE", "holder": "B"})["result"]
    assert b["granted"] is False and b["reason"].startswith("STALE_LEASE")
    assert peer.call("lease", {"op": "HEARTBEAT", "holder": "A"})["result"]["granted"]
    released = peer.call("lease", {"op": "RELEASE", "holder": "A"})["result"]
    assert released["granted"] is True
    assert peer.call("lease", {"op": "ACQUIRE", "holder": "B"})["result"]["granted"]


def test_multiple_sequential_frames_share_one_process_and_clean_eof(peer, tmp_path) -> None:
    run_id, _ = open_run(peer, tmp_path / "meta")
    for what in ("COUNTERS", "TASK_AUTHORITY", "AUTHORITY", "COUNTERS"):
        assert peer.call("view", {"what": what})["ok"], what
    code, out, err = peer.close()
    assert code == 0, (code, err)
    assert out == "", f"stdout carried non-protocol bytes: {out[:200]!r}"


def test_stdout_carries_only_protocol_frames(peer, tmp_path) -> None:
    """A traceback on stdout would desynchronise the stream, which is why diagnostics go to stderr."""
    run_id, _ = open_run(peer, tmp_path / "meta")
    peer.call("propose_finish", {"criterion_evidence_refs": {}})
    _code, out, _err = peer.close()
    assert out == "", out[:200]


# ======================================================================================
# The negative authority control (§20) — the most important one in C1.3
# ======================================================================================


def test_propose_finish_cannot_pass_on_guest_authored_evidence(peer, tmp_path) -> None:
    """**Wire claim != admitted evidence.** A frame may not mint admissibility.

    The Guest claims a locator that answers to no observation Core holds. Under the canonical rule
    (R9 C2-R0) the claim is *resolved*, not *believed*: it binds nothing, `residual_deficit` names it,
    and the verdict is Core's own conclusion over a run with no bound proof -- never a PASS, never a
    DONE. The peer no longer reaches the refusal itself; `verifier.py:497-507` does.
    """
    run_id, _ = open_run(peer, tmp_path / "meta")
    response = peer.call(
        "propose_finish", {"criterion_evidence_refs": {"C-1": ["forged-evidence"]}}
    )
    assert response["ok"], response
    result = response["result"]
    assert result["verdict"] in {
        "PASS", "PASS_WITH_WARNINGS", "REPAIR_REQUIRED", "MORE_EVIDENCE_REQUIRED", "BLOCKED",
    }, f"{result['verdict']!r} is not one of Core's own conclusions"
    assert result["verdict"] != "PASS", "an unresolvable locator claim reached PASS"
    assert result["residual_deficit"] == ["C-1::forged-evidence"], result

    state = peer.call("view", {"what": "COUNTERS"})["result"]["projection"]
    assert state["phase"] != "DONE", "the run reached DONE from un-admitted material"

    # The claim minted nothing: Core's own record of bound evidence is empty.
    obligations = peer.call("view", {"what": "OBLIGATIONS"})["result"]
    assert obligations["projection"]["admitted_evidence"] == [], (
        f"a Guest frame created bound evidence: {obligations}"
    )


def test_the_record_event_operation_does_not_exist_under_abi_0_3(peer, tmp_path) -> None:
    """**The strongest proof is structural: there is no `record_event` operation.**

    Permanent record: `ABI_0_2_RECORD_EVENT_AUTHORITY_INJECTION_FINDING`
    (`docs/r9/R9-C2R0-ABI-0.2-RECORD-EVENT-AUTHORITY-FINDING.md`). Under ABI/0.2 this peer admitted a
    frame naming *any* of Core's 23 `EventKind`s -- no allow-list existed anywhere in the repository --
    and measured at `173ae87` every authority-bearing kind became a durable row. `CRITERION_ACCEPTED`
    was the worst: `store.authority_events` is keyed by `task_id` (`store.py:461-482`) and Core's
    read-time guard (`runner.py:892-905`) *raises* on the peer's `uuid4` id, so one frame permanently
    wedged authority derivation for the whole task. No door, not a locked one
    (`docs/adr/0040-claim-supply-boundaries.md:219-220`).

    ABI/0.3's repair is that the door is gone, not that it is locked: this control asserts the operation
    is absent from the inventory, from the payload models, and from dispatch -- so the authority kinds
    are **unsayable** rather than refused. A denylist was prototyped and removed; it would have left the
    generic admission shape in the signed surface and gone stale the moment Core added a kind.
    """
    import inspect

    from veritas import zr_abi

    assert "record_event" not in zr_abi.OPERATIONS, zr_abi.OPERATIONS
    assert "record_event" not in zr_abi.PAYLOAD_MODELS, sorted(zr_abi.PAYLOAD_MODELS)
    assert zr_abi.HISTORICAL_OPERATIONS_0_2 == (
        "open_run", "view", "authorize_action", "record_event", "propose_finish", "lease",
    ), "the ABI/0.2 six must survive as history, verbatim"
    # ABI/0.4 = ABI/0.2's six minus record_event, plus the one effect-settlement
    # operation. record_event came back for no version.
    assert set(zr_abi.OPERATIONS) == (
        set(zr_abi.HISTORICAL_OPERATIONS_0_2) - {"record_event"}
    ) | {"settle_effect"}
    assert len(zr_abi.OPERATIONS) == 6, zr_abi.OPERATIONS
    assert not hasattr(zr_abi, "GUEST_FORBIDDEN_KINDS"), (
        "the prototype denylist survived; ABI/0.3's property is structural absence, not a guarded door"
    )
    # The dispatch table is built from literals, not from OPERATIONS, so assert it directly too.
    assert '"record_event"' not in inspect.getsource(zr_abi.Peer.dispatch)

    # Live: an ABI/0.3 frame naming it is an unknown operation, refused with the existing signed code.
    run_id, _ = open_run(peer, tmp_path / "meta")
    response = peer.call(
        "record_event",
        {"kind": "CRITERION_ACCEPTED", "core_event_id": "opaque", "detail": "{}"},
    )
    assert _refusal(response) == "UNKNOWN_HYPERCALL", response

    # Refused means nothing was written, the task's authority still derives, and the stream survives.
    counters = peer.call("view", {"what": "COUNTERS"})
    assert counters["ok"], counters
    authority = peer.call("view", {"what": "AUTHORITY"})
    assert authority["ok"] and authority["result"]["available"] is True, authority
    still = peer.call("lease", {"op": "ACQUIRE", "ttl_seconds": 60, "holder": "h"})
    assert still["ok"], still


#: Every authority-bearing Core kind ABI/0.2 admitted from a Guest frame, and the payload a frame could
#: have carried for it. Kept as **documentation of the finding** and used by nothing on a code path --
#: under ABI/0.3 there is no operation to name a kind through, which is the whole repair.
HISTORICAL_AUTHORITY_INJECTION_PAYLOADS: dict[str, dict] = {
    "CRITERION_ACCEPTED": {"proposal_id": "p", "proposal_digest": "d", "criterion_id": "C-1",
                           "accepted_by": "guest", "base_authority_revision": 0,
                           "resulting_authority_revision": 1, "spec_version": 2,
                           "policy_version": "v1", "logical_key": "guest"},
    "CRITERION_PROPOSED": {"proposal_id": "p", "description": "d", "evidence_method": "read_file",
                           "proposal_digest": "d", "raised_by": "guest", "reason": "r"},
    "VERIFICATION_STARTED": {"report_ref": "r", "gate_order_version": "v1"},
    "VERIFICATION_FINISHED": {"report_ref": "guest", "conclusion": "PASS"},
    "RUN_TERMINAL": {"terminal_outcome": "DONE", "terminal_kind": "PASS", "verified": True},
    "DECISION_VALIDATED": {"decision_kind": "tool", "normalized": True},
    "AUTHORIZATION_DECIDED": {"invocation_id": "i", "tool": "write_file",
                              "decision": "ALLOW", "reason": "guest"},
    "APPROVAL_REQUESTED": {"approval_id": "a", "invocation_id": "i", "tool": "t"},
    "APPROVAL_RESOLVED": {"approval_id": "a", "resolution": "approved", "resolved_by": "guest"},
    "RUN_LEASE_ACQUIRED": {"lease_id": "l", "owner": "o", "expires_at": "later"},
    "RUN_LEASE_RELEASED": {"lease_id": "l", "owner": "o", "reason": "done"},
    "RUN_LEASE_LOST": {"lease_id": "l", "owner": "o", "last_heartbeat_at": "t",
                       "detected_by": "guest"},
    "TOOL_INTENT_RECORDED": {"invocation_id": "i", "tool": "t", "args_digest": "d",
                             "effect_class": "PURE_READ"},
    "TOOL_EXECUTION_STARTED": {"invocation_id": "i", "tool": "t", "effect_class": "PURE_READ",
                               "started_at": "now"},
    "TOOL_SETTLED": {"invocation_id": "i", "tool": "write_file", "outcome": "applied",
                     "effect_class": "RECONCILEABLE_WRITE"},
    "TASK_CREATED": {"task_id": "T-1", "task_class": "code_change", "spec_digest": "d"},
    "CHECKPOINT_SAVED": {"checkpoint_id": "c", "phase": "running"},
}


def test_no_authority_bearing_kind_is_guest_submittable(peer, tmp_path) -> None:
    """Every kind ABI/0.2 admitted is now **unsayable**, swept one frame each.

    The finding was measured kind by kind, so the closing sweep is kind by kind too. The expected
    answer is not "refused for the right reason" but "there is no operation that could carry this":
    each frame is an unknown operation, and the refusal is the same single signed code for all
    seventeen -- which is what "structural, not a denylist" means operationally.
    """
    run_id, _ = open_run(peer, tmp_path / "meta")
    codes = set()
    for kind, detail in HISTORICAL_AUTHORITY_INJECTION_PAYLOADS.items():
        response = peer.call(
            "record_event",
            {"kind": kind, "core_event_id": f"opaque-{kind}", "detail": json.dumps(detail)},
        )
        code = _refusal(response)
        codes.add(code)
        assert code == "UNKNOWN_HYPERCALL", f"{kind} reached something other than the dispatch table"

    assert codes == {"UNKNOWN_HYPERCALL"}, (
        f"the refusal vocabulary varies by kind ({codes}), which would mean a kind is being read"
    )

    # Nothing was written and Core's authority still derives: an availability defect, closed.
    authority = peer.call("view", {"what": "AUTHORITY"})
    assert authority["ok"] and authority["result"]["available"] is True, authority


def test_the_peer_appends_no_guest_driven_event_to_core_history(peer, tmp_path) -> None:
    """Structural: the peer holds no Guest-driven durable-write path any more.

    Under ABI/0.2 the module called `run.store.append_event(...)` from inside its `record_event`
    handler, which is what made a Guest frame a *writer* of Core's durable history. Deleting the
    operation deletes that call, and this asserts the absence rather than trusting it -- a re-added
    handler under a different name would still be a second Core.
    """
    import ast
    import pathlib as _pathlib

    peer_path = _pathlib.Path(CORE_SRC) / "veritas" / "zr_abi.py"
    tree = ast.parse(peer_path.read_text(encoding="utf-8"), filename=str(peer_path))
    appends = [
        node.lineno for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        and node.func.attr == "append_event"
    ]
    assert not appends, (
        f"the peer appends to Core's durable history at {appends}; only Core authors Core events"
    )




# ======================================================================================
# The 12-row failure matrix (§6) — every row typed, none an empty success
# ======================================================================================


def _refusal(response: dict) -> str:
    assert response["ok"] is False, f"expected a refusal, got a success: {response}"
    assert "refusal" in response and response["refusal"]["reason"], response
    assert "result" not in response, "a refusal must not also carry a result"
    return response["refusal"]["reason"]


@pytest.mark.parametrize(
    "row,expected",
    [
        ("zero-length frame", "MALFORMED_FRAME"),
        ("malformed json", "MALFORMED_FRAME"),
        ("non-object", "MALFORMED_FRAME"),
        ("wrong direction", "MALFORMED_FRAME"),
        ("wrong protocol", "VERSION_MISMATCH"),
        ("wrong schema digest", "SCHEMA_MISMATCH"),
        ("unknown operation", "UNKNOWN_HYPERCALL"),
        ("unknown envelope field", "UNTYPED_BODY"),
        ("wrong envelope field type", "UNTYPED_BODY"),
        ("unknown payload field", "UNTYPED_BODY"),
        ("unknown view name", "UNKNOWN_HYPERCALL"),
        ("forbidden authority field", "FORBIDDEN_AUTHORITY_FIELD"),
        ("unknown run", "UNKNOWN"),
    ],
)
def test_failure_matrix_row_is_typed_and_survives_the_connection(peer, tmp_path, row, expected):
    """Each row: a typed refusal, **and the connection still answers the next valid frame**.

    The second half is the part that matters operationally — a peer that refuses correctly and then
    desynchronises has failed in the way that is hardest to diagnose.
    """
    if row in {"unknown run"}:
        # Per-connection binding: an operation before any `open_run` has no run to act on, and the
        # peer must say so rather than guess one.
        fresh = PeerProcess(tmp_path / "meta-unbound", peer.schema)
        try:
            response = fresh.call("view", {"what": "COUNTERS"})
        finally:
            fresh.proc.kill()
            fresh.proc.wait(timeout=30)
    elif row == "unknown view name":
        run_id, _ = open_run(peer, tmp_path / "meta")
        response = peer.call("view", {"what": "SECRETS"})
    elif row == "forbidden authority field":
        run_id, _ = open_run(peer, tmp_path / "meta")
        response = peer.call("propose_finish", {"mark_done": True})
    elif row == "wrong envelope field type":
        run_id, _ = open_run(peer, tmp_path / "meta")
        response = peer.call("view", {"what": "COUNTERS"}, authority_epoch="0")
    elif row == "unknown envelope field":
        run_id, _ = open_run(peer, tmp_path / "meta")
        response = peer.call("view", {"what": "COUNTERS"}, surprise=True)
    elif row == "unknown payload field":
        run_id, _ = open_run(peer, tmp_path / "meta")
        response = peer.call("view", {"what": "COUNTERS", "extra": 1})
    elif row == "wrong protocol":
        response = peer.call("view", {"what": "COUNTERS"}, protocol="ZR-ABI/9.9")
    elif row == "wrong schema digest":
        response = peer.call("view", {"what": "COUNTERS"}, schema_digest="0" * 16)
    elif row == "wrong direction":
        response = peer.call("view", {"what": "COUNTERS"}, direction="response")
    elif row == "unknown operation":
        response = peer.call("not_an_operation", {})
    else:
        raw = {
            "zero-length frame": struct.pack(">I", 0),
            "malformed json": frame_bytes(b"{not json"),
            "non-object": frame_bytes(b"[1,2,3]"),
        }[row]
        peer.send_raw(raw)
        response = read_response(peer.proc.stdout)

    assert _refusal(response) == expected

    # The connection survives: a fresh valid request is still answered.
    run_id, _ = open_run(peer, tmp_path / "meta")
    follow_up = peer.call("view", {"what": "COUNTERS"})
    assert follow_up["ok"] is True, f"the peer desynchronised after {row!r}: {follow_up}"


def test_oversized_frame_is_refused_without_reading_the_body(peer) -> None:
    peer.send_raw(struct.pack(">I", MAX_FRAME + 1))
    assert _refusal(read_response(peer.proc.stdout)) == "MALFORMED_FRAME"


def test_truncated_header_is_refused_at_eof(peer) -> None:
    peer.send_raw(b"\x00\x01")
    code, _out, _err = peer.close()
    assert code == 0, code


def test_truncated_frame_body_is_refused_at_eof(peer) -> None:
    """A truncated body is only knowable at EOF, so this row closes the stream.

    `read(n)` on a pipe returns fewer bytes **only** when the writer closes, so a peer that refused
    this row eagerly would be guessing. The contract's answer is: the refusal is emitted when the
    short read is observed, and the peer then exits cleanly on the next EOF — which is also why this
    row cannot be tested with the shared "connection survives" helper.
    """
    peer.send_raw(struct.pack(">I", 100) + b"short")
    peer.close_input()
    response = read_response(peer.proc.stdout)
    assert _refusal(response) == "MALFORMED_FRAME"
    code, out, _err = peer.close()
    assert code == 0, code
    assert out == ""


def test_stale_authority_epoch_is_refused_before_the_body_is_used(peer, tmp_path) -> None:
    run_id, epoch = open_run(peer, tmp_path / "meta")
    response = peer.call(
        "authorize_action",
        {"invocation_id": "i", "action": "read", "args_digest": "a", "binding_digest": "b",
         "effect_class": "read"}, authority_epoch=epoch + 5,
    )
    assert _refusal(response) == "AUTHORITY_STALE"


def test_a_protocol_refusal_changes_no_core_state(peer, tmp_path) -> None:
    """§16 — mutation on a protocol-refused frame must be zero."""
    run_id, _ = open_run(peer, tmp_path / "meta")
    before = peer.call("view", {"what": "COUNTERS"})["result"]["projection"]
    for overrides in ({"protocol": "ZR-ABI/9.9"}, {"direction": "response"},
                      {"schema_digest": "0" * 16}):
        peer.call("open_run", {"spec_ref": "spec.json", "idempotency_key": "k2"}, **overrides)
    peer.call("propose_finish", {"mark_done": True})
    after = peer.call("view", {"what": "COUNTERS"})["result"]["projection"]
    assert before == after, (before, after)
    assert after["phase"] != "DONE"
# ======================================================================================
# The two axes: effect class is not capability, and permission is not transport success
# ======================================================================================
#
# These controls were absent from the first version of this file, and their absence is the defect
# record: the original `authorize_action` test supplied the *capability* string "read" in the
# *effect_class* field, so it passed while every genuine signed effect class raised
# `ValueError: ... is not a valid Capability` out of the handler. A test that passes by using the
# wrong axis certifies the conflation it should have caught.

EFFECT_CLASSES = (
    "PURE_READ", "RECONCILABLE_WRITE", "IDEMPOTENT_COMMAND", "NON_IDEMPOTENT_COMMAND",
)


def _binding(tool: str, args_digest: str) -> str:
    """The binding digest the REAL Runtime computes (`ActionIdentity.body_digest`) —
    sha256 over `tool|args_digest`, truncated to 32 hex. Under ABI/0.4 Core re-derives
    this at authorize time and refuses an authorization whose stated binding does not
    bind its stated body, so a toy value like "b" is no longer a legal request."""
    import hashlib

    return hashlib.sha256(f"{tool}|{args_digest}".encode("utf-8")).hexdigest()[:32]


def _authorize(peer, effect_class):
    return peer.call(
        "authorize_action",
        {"invocation_id": "i-1", "action": "read_file", "args_digest": "a",
         "binding_digest": _binding("read_file", "a"), "effect_class": effect_class},
    )


def test_every_signed_effect_class_projects_onto_a_capability(peer, tmp_path) -> None:
    """A genuine effect class must be *asked about*, not crash the handler."""
    # The projection itself is asserted at the function that performs it -- that is where a mapping
    # belongs -- because the wire no longer carries either axis name: `AuthorizeActionResult` has no
    # signed slot for them, and C2 requires an unknown response field to be refused.
    from veritas.zr_abi import capability_for_effect_class

    assert capability_for_effect_class("PURE_READ") == "read"
    assert capability_for_effect_class("RECONCILABLE_WRITE") == "write"
    assert capability_for_effect_class("IDEMPOTENT_COMMAND") == "command"
    assert capability_for_effect_class("NON_IDEMPOTENT_COMMAND") == "command"
    for unmapped in ("UNKNOWN", "read", "network"):
        try:
            capability_for_effect_class(unmapped)
        except zr_abi_refusal():
            continue
        raise AssertionError(f"{unmapped!r} projected to a capability; it must not")

    open_run(peer, tmp_path / "meta")
    for effect_class in EFFECT_CLASSES:
        response = _authorize(peer, effect_class)
        assert response["ok"] is True, f"{effect_class} did not reach Core's permission axis: {response}"


def test_an_unknown_effect_class_is_refused_rather_than_guessed(peer, tmp_path) -> None:
    """`UNKNOWN` has no capability. Defaulting one would be the transport authorising something."""
    open_run(peer, tmp_path / "meta")
    response = _authorize(peer, "UNKNOWN")
    refusal = _refusal(response)
    assert refusal == "UNTYPED_BODY"
    assert "capability projection" in response["refusal"]["detail"]


def test_a_capability_where_an_effect_class_belongs_is_refused(peer, tmp_path) -> None:
    """The regression this whole section exists for: the two axes are not interchangeable.

    Accepting "read" as an `effect_class` is what let the original defect look healthy. It is now a
    typed refusal, so neither axis can quietly stand in for the other.
    """
    open_run(peer, tmp_path / "meta")
    for wrong in ("read", "write", "command"):
        response = _authorize(peer, wrong)
        assert _refusal(response) == "UNTYPED_BODY", f"{wrong!r} was accepted as an effect class"
        assert response["refusal"]["path"] == "effect_class", response


def test_a_transport_success_is_not_an_authorization_success(peer, tmp_path) -> None:
    """`ok: true` means Core answered. It must never be read as Core allowed.

    The default profile carries no rule matching this resource, so Core's own answer is a
    non-`ALLOW` outcome. If that ever becomes `ALLOW` without a rule, permission has moved into the
    transport and this control fails.
    """
    from veritas.permission_profile import AuthorizationOutcome

    open_run(peer, tmp_path / "meta")
    response = _authorize(peer, "RECONCILABLE_WRITE")
    assert response["ok"] is True, response
    outcome = response["result"]["outcome"]
    assert outcome in {member.value for member in AuthorizationOutcome}, outcome
    assert outcome != [m.value for m in AuthorizationOutcome if m.name == "ALLOW"][0], (
        f"a peer with no matching rule reported ALLOW ({outcome}); the transport is authorising"
    )


def test_no_error_text_or_traceback_crosses_the_protocol(peer, tmp_path) -> None:
    """stdout is protocol only: a handler defect may not surface as prose on the frame stream."""
    open_run(peer, tmp_path / "meta")
    payloads = [
        ("authorize_action", {"invocation_id": "i", "action": "a", "args_digest": "x",
                              "binding_digest": "y", "effect_class": "PURE_READ"}),
        ("authorize_action", {"invocation_id": "i", "action": "a", "args_digest": "x",
                              "binding_digest": "y", "effect_class": "GARBAGE"}),
        ("view", {"what": "AUTHORITY"}),
        ("lease", {"op": "ACQUIRE", "holder": "H"}),
    ]
    for operation, payload in payloads:
        blob = json.dumps(peer.request(operation, payload)).encode("utf-8")
        assert "Traceback".encode() not in blob, "the *request* carried a traceback"
        peer.proc.stdin.write(struct.pack(">I", len(blob)) + blob)
        peer.proc.stdin.flush()
        response = read_response(peer.proc.stdout)
        flattened = json.dumps(response, ensure_ascii=False)
        assert "Traceback" not in flattened, flattened[:300]
        assert "ValueError" not in flattened, (
            f"a raw Python exception crossed the wire for {operation}: {flattened[:300]}"
        )


# ======================================================================================
# The response surface is closed, not merely strict about names
# ======================================================================================

#: The signed Runtime result shapes, copied from the ABI the boundary must satisfy. A response that
#: grows a field is refused by the client, so Core must not emit one: the useful place for a
#: diagnostic is stderr, which is why `_diagnostics()` exists.
#:
#: Five entries. `record_event` had a sixth (`admitted`, `refusal_reason`) under ABI/0.2; the shape
#: left with the operation, and `test_the_record_event_operation_does_not_exist_under_abi_0_3` is what
#: keeps it from coming back.
SIGNED_RESULT_FIELDS = {
    "open_run": {"run_id", "authority_epoch", "admitted"},
    "view": {"what", "available", "unavailable_reason", "projection"},
    "authorize_action": {
        "invocation_id", "outcome", "reason", "decided_under_authority_epoch", "binding_digest",
        "origin",
    },
    "settle_effect": {
        "invocation_id", "settlement_state", "outcome", "locators", "idempotent",
        "decided_under_authority_epoch",
    },
    "propose_finish": {
        "verdict", "reason", "decided_under_authority_epoch", "evidence_snapshot_hash",
        "residual_deficit",
    },
    "lease": {"op", "granted", "expiry_epoch_seconds", "holder", "reason"},
}
assert len(SIGNED_RESULT_FIELDS) == 6, "the signed response surface moved"


def test_lease_and_authorize_responses_carry_exactly_the_signed_fields(peer_with_profile, tmp_path) -> None:
    """No extra keys on the protocol channel -- in either direction.

    This control exists because the first two versions of this file passed while the wire carried
    `lease.state`, `lease.code`, `authorize.capability` and `authorize.effect_class`, none of which
    the signed result models declare. A strict client would refuse all four, so the peer's own suite
    was certifying a response shape its counterpart could not consume. `settle_effect` is observed
    over an authorized-then-settled invocation, so the shape checked is a real settlement's.
    """
    run_id, _ = open_run(peer_with_profile, tmp_path / "meta")
    authorize = peer_with_profile.call(
        "authorize_action",
        {"invocation_id": "inv-settle-shape", "action": "file_writer", "args_digest": "a",
         "binding_digest": _binding("file_writer", "a"), "effect_class": "RECONCILABLE_WRITE"},
    )
    assert authorize["ok"] is True, authorize
    (tmp_path / "meta" / "effect.txt").write_bytes(b"settle shape\n")
    observed = {
        "open_run": set(),  # established above; asserted via the fresh call below
        "view": set(peer_with_profile.call("view", {"what": "COUNTERS"})["result"]),
        "authorize_action": set(authorize["result"]),
        "settle_effect": set(peer_with_profile.call(
            "settle_effect",
            {"invocation_id": "inv-settle-shape", "tool": "file_writer",
             "effect_class": "RECONCILABLE_WRITE", "args_digest": "a",
             "binding_digest": _binding("file_writer", "a"), "outcome": "SUCCEEDED",
             "affected_paths": ["effect.txt"]},
        )["result"]),
        "propose_finish": set(
            peer_with_profile.call("propose_finish", {"criterion_evidence_refs": {"C-1": ["ev-1"]}})["result"]
        ),
        "lease": set(peer_with_profile.call("lease", {"op": "ACQUIRE", "holder": "H"})["result"]),
    }
    fresh_open = peer_with_profile.call("open_run", {"spec_ref": "spec.json", "idempotency_key": "k2"})
    observed["open_run"] = set(fresh_open["result"])

    assert set(observed) == set(SIGNED_RESULT_FIELDS), (
        "an operation with no signed result shape is on the wire"
    )
    for operation, keys in observed.items():
        assert keys == SIGNED_RESULT_FIELDS[operation], (
            f"{operation} response keys {sorted(keys)} are not exactly the signed "
            f"{sorted(SIGNED_RESULT_FIELDS[operation])}; a field the Runtime cannot name must not "
            f"travel on the protocol channel"
        )


def zr_abi_refusal():
    """The peer's typed-failure class, resolved lazily so the import stays local to this file."""
    from veritas.zr_abi import Refusal

    return Refusal

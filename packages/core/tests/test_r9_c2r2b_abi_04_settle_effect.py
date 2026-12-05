"""R9 C2-R2B — `settle_effect` over the real ZR-ABI/0.4 wire: the S1-S10 controls.

Every test here launches `python -m veritas.zr_abi` as a child and speaks length-prefixed
frames, exactly as `test_zr_abi_peer.py` does; the framing helpers are written twice on
purpose so a framing defect in either file is caught rather than shared. What this file
adds is the settlement story end to end on the wire:

* the happy path: authorize (durable) -> settle -> a Core Observation exists whose
  locators CORE derived from the actual bytes -> a later finish claim against that
  locator binds canonical evidence Core minted;
* the refusal matrix S1-S8: unknown invocation, identity disagreement, tampered
  binding, refused authorization, idempotent replay, conflicting replay — each a typed
  refusal or a deterministic idempotent answer, never an empty success;
* the shape guarantees S5-S6: a criterion id, an evidence payload, or any
  authority-bearing field cannot even be represented in the request, and the forbidden
  authority scan names the attempt before the payload model sees it.

The verifier's verdict on the finished claim is Core's business (gates unrelated to
observation origin may legitimately demand repair); what this suite asserts is that the
evidence Core binds comes from the Observation Core settled — never from the frame.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys

import pytest

CORE_ROOT = pathlib.Path(__file__).resolve().parents[1]
CORE_SRC = CORE_ROOT / "src"
MAX_FRAME = 1 << 20


def _env() -> dict:
    return {**os.environ, "PYTHONPATH": str(CORE_SRC)}


def encode(message: dict) -> bytes:
    body = json.dumps(message, sort_keys=True).encode("utf-8")
    return struct.pack(">I", len(body)) + body


def read_response(stream) -> dict:
    header = stream.read(4)
    assert len(header) == 4, "peer closed mid-frame"
    (length,) = struct.unpack(">I", header)
    return json.loads(stream.read(length).decode("utf-8"))


def _binding(tool: str, args_digest: str) -> str:
    """The Runtime's own binding formula (`ActionIdentity.body_digest`)."""
    return hashlib.sha256(f"{tool}|{args_digest}".encode("utf-8")).hexdigest()[:32]


def _digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


class PeerProcess:
    """A real child peer, with the operator profile the 0.4 authorize story needs."""

    def __init__(self, meta_root: pathlib.Path, schema: dict, *, profile_path: pathlib.Path) -> None:
        self.schema = schema
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "veritas.zr_abi", "--meta-root", str(meta_root),
             "--permission-profile", str(profile_path)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=_env(),
        )
        self._n = 0

    def call(self, operation: str, payload: dict, **overrides) -> dict:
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
        self.proc.stdin.write(encode(message))
        self.proc.stdin.flush()
        return read_response(self.proc.stdout)

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=30)


@pytest.fixture(scope="module")
def schema() -> dict:
    proc = subprocess.run(
        [sys.executable, "-m", "veritas.zr_abi", "--export-schema"],
        capture_output=True, text=True, env=_env(), timeout=120, check=True,
    )
    return json.loads(proc.stdout)


@pytest.fixture()
def profile_path(tmp_path) -> pathlib.Path:
    """The operator's profile: one rule allowing `write`. Authored by Core's own model."""
    from veritas.contracts import Capability, PermissionProfileV2, PermissionRule

    profile = PermissionProfileV2(
        rules=[PermissionRule(capabilities=[Capability("write")], authorization="allow")]
    )
    path = tmp_path / "operator-profile.json"
    path.write_text(profile.model_dump_json(), encoding="utf-8")
    return path


@pytest.fixture()
def peer(tmp_path, schema, profile_path):
    """A peer over a workspace that doubles as the effect's target directory."""
    meta = tmp_path / "meta"
    spec = {
        "task_id": "T-SETTLE", "spec_version": 2, "repo_root": str(meta),
        "request": "settle real effects",
        "success_conditions": [
            {"criterion_id": "C-1", "description": "the file exists with the agreed content",
             "evidence_method": "read_file", "evidence_paths": ["effect.txt"]},
        ],
    }
    meta.mkdir(parents=True)
    (meta / "spec.json").write_text(json.dumps(spec), encoding="utf-8")
    process = PeerProcess(meta, schema, profile_path=profile_path)
    process.meta = meta
    opened = process.call("open_run", {"spec_ref": "spec.json", "idempotency_key": "k1"})
    assert opened["ok"], opened
    yield process
    process.close()


def _authorize(peer: PeerProcess, *, invocation_id="inv-1", tool="file_writer",
               args_digest="args-A", effect_class="RECONCILABLE_WRITE") -> dict:
    return peer.call("authorize_action", {
        "invocation_id": invocation_id, "action": tool, "args_digest": args_digest,
        "binding_digest": _binding(tool, args_digest), "effect_class": effect_class,
    })


def _settle(peer: PeerProcess, *, content: bytes = b"effect body\n", invocation_id="inv-1",
            tool="file_writer", args_digest="args_digest",
            effect_class="RECONCILABLE_WRITE", outcome="SUCCEEDED",
            paths=("effect.txt",), write=True, binding_digest=None, error_class=None,
            authority_epoch=None) -> dict:
    if write:
        for relative in paths:
            target = peer.meta / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
    args_digest = args_digest if args_digest != "args_digest" else "args-A"
    payload = {
        "invocation_id": invocation_id, "tool": tool, "effect_class": effect_class,
        "args_digest": args_digest,
        "binding_digest": binding_digest or _binding(tool, args_digest),
        "outcome": outcome, "affected_paths": list(paths),
    }
    if error_class is not None:
        payload["error_class"] = error_class
    overrides = {} if authority_epoch is None else {"authority_epoch": authority_epoch}
    return peer.call("settle_effect", payload, **overrides)


def _refusal(response: dict) -> str:
    assert response["ok"] is False, f"expected a refusal, got: {response}"
    return response["refusal"]["reason"]


# ======================================================================================
# The happy path, and the locator Core derives
# ======================================================================================


def test_authorized_effect_settles_with_core_derived_locators(peer) -> None:
    content = b"effect body\n"
    authorized = _authorize(peer)
    assert authorized["ok"] is True, authorized
    settled = _settle(peer, content=content)
    assert settled["ok"] is True, settled
    result = settled["result"]
    assert result["invocation_id"] == "inv-1"
    assert result["settlement_state"] == "SETTLED"
    assert result["outcome"] == "applied"
    assert result["idempotent"] is False
    # The locator is CORE's derivation over the bytes CORE hashed: file:<rel>#<sha256>.
    assert result["locators"] == [f"file:effect.txt#{_digest(content)}"]
    assert result["decided_under_authority_epoch"] == 0


def test_the_settled_locator_answers_a_later_finish_claim(peer) -> None:
    """S10 on the wire: settle, then claim the locator Core published. Core binds the
    evidence from its own Observation — the deficit is empty and the evidence id is the
    one Core minted (`ev-<invocation>-<n>`), never a string the Guest typed."""
    assert _authorize(peer)["ok"] is True
    settled = _settle(peer)
    assert settled["ok"] is True, settled
    locator = settled["result"]["locators"][0]

    claimed = peer.call("propose_finish", {"criterion_evidence_refs": {"C-1": [locator]}})
    assert claimed["ok"] is True, claimed
    assert claimed["result"]["residual_deficit"] == [], claimed["result"]

    obligations = peer.call("view", {"what": "OBLIGATIONS"})["result"]
    assert obligations["available"] is True, obligations
    assert obligations["projection"]["admitted_evidence"] == ["C-1::ev-inv-1-0"], obligations

    # The path-prefix spelling resolves with the verifier's own matching rule, not by luck.
    claimed_path = peer.call("propose_finish", {"criterion_evidence_refs": {"C-1": ["file:effect.txt"]}})
    assert claimed_path["ok"] is True, claimed_path
    assert claimed_path["result"]["residual_deficit"] == [], claimed_path["result"]


# ======================================================================================
# The refusal matrix
# ======================================================================================


def test_s1_settling_an_invocation_core_never_authorized_is_refused(peer) -> None:
    response = _settle(peer, invocation_id="inv-ghost", write=True)
    assert _refusal(response) == "UNKNOWN_INVOCATION"
    assert "was ever authorized" in response["refusal"]["detail"]


def test_s3_settlement_identity_disagreeing_with_the_authorization_is_refused(peer) -> None:
    assert _authorize(peer)["ok"] is True
    for field, value in [("tool", "other_tool"), ("args_digest", "args-B"),
                         ("effect_class", "PURE_READ")]:
        response = _settle(peer, **{field: value})
        assert _refusal(response) == "SETTLEMENT_CONFLICT", field


def test_s4_a_tampered_binding_digest_is_refused(peer) -> None:
    assert _authorize(peer)["ok"] is True
    response = _settle(peer, binding_digest="0" * 32)
    assert _refusal(response) == "SETTLEMENT_CONFLICT"
    assert response["refusal"]["path"] == "binding_digest"


def test_a_refused_authorization_cannot_settle(peer, tmp_path, schema) -> None:
    """With NO operator rule matching, Core's own decision is a non-allow; the row
    records it and the settlement is refused — even though the effect really executed."""
    profile_path = tmp_path / "empty-profile.json"
    from veritas.contracts import PermissionProfileV2

    profile_path.write_text(PermissionProfileV2(rules=[]).model_dump_json(), encoding="utf-8")
    from veritas.zr_abi import PROTOCOL_VERSION  # noqa: F401  (import guard: peer reachable)

    bare = PeerProcess(peer.meta, schema, profile_path=profile_path)
    bare.meta = peer.meta
    try:
        opened = bare.call("open_run", {"spec_ref": "spec.json", "idempotency_key": "k-bare"})
        assert opened["ok"], opened
        authorized = bare.call("authorize_action", {
            "invocation_id": "inv-1", "action": "file_writer", "args_digest": "args-A",
            "binding_digest": _binding("file_writer", "args-A"),
            "effect_class": "RECONCILABLE_WRITE",
        })
        assert authorized["ok"] is True, authorized
        assert authorized["result"]["outcome"] != "allow", (
            "a ruleless profile allowed a write; permission moved into the transport"
        )
        response = _settle(bare)
        assert _refusal(response) == "SETTLEMENT_UNAUTHORIZED"
    finally:
        bare.close()


def test_s7_the_same_settlement_replay_is_idempotent(peer) -> None:
    content = b"effect body\n"
    assert _authorize(peer)["ok"] is True
    first = _settle(peer, content=content)
    second = _settle(peer, content=content)
    assert first["ok"] and second["ok"], (first, second)
    assert first["result"]["idempotent"] is False
    assert second["result"]["idempotent"] is True
    assert second["result"]["locators"] == first["result"]["locators"]
    assert second["result"]["outcome"] == first["result"]["outcome"]


def test_s8_a_conflicting_replay_fails_closed(peer) -> None:
    assert _authorize(peer)["ok"] is True
    assert _settle(peer)["ok"] is True
    # Same invocation, different claimed result.
    response = _settle(peer, outcome="FAILED", write=False, error_class="LATE_FAILURE")
    assert _refusal(response) == "SETTLEMENT_CONFLICT"
    # Same invocation, different claimed paths.
    response = _settle(peer, paths=("elsewhere.txt",))
    assert _refusal(response) == "SETTLEMENT_CONFLICT"


def test_s8_a_changed_world_fails_closed(peer) -> None:
    assert _authorize(peer)["ok"] is True
    assert _settle(peer)["ok"] is True
    (peer.meta / "effect.txt").write_bytes(b"tampered after the fact\n")
    response = _settle(peer, write=False)
    assert _refusal(response) == "SETTLEMENT_CONFLICT"


def test_settling_under_a_stale_epoch_is_refused_before_any_semantics(peer) -> None:
    assert _authorize(peer)["ok"] is True
    response = _settle(peer, authority_epoch=7)
    assert _refusal(response) == "AUTHORITY_STALE"


# ======================================================================================
# The request shape: authority cannot enter through settle_effect
# ======================================================================================


def test_s5_a_criterion_id_cannot_enter_the_settlement_payload(peer) -> None:
    assert _authorize(peer)["ok"] is True
    payload = {
        "invocation_id": "inv-1", "tool": "file_writer", "effect_class": "RECONCILABLE_WRITE",
        "args_digest": "args-A", "binding_digest": _binding("file_writer", "args-A"),
        "outcome": "SUCCEEDED", "affected_paths": ["effect.txt"],
        "criterion_id": "C-1",
    }
    response = peer.call("settle_effect", payload)
    assert _refusal(response) == "UNTYPED_BODY"


def test_s6_an_evidence_record_cannot_enter_the_settlement_payload(peer) -> None:
    assert _authorize(peer)["ok"] is True
    payload = {
        "invocation_id": "inv-1", "tool": "file_writer", "effect_class": "RECONCILABLE_WRITE",
        "args_digest": "args-A", "binding_digest": _binding("file_writer", "args-A"),
        "outcome": "SUCCEEDED", "affected_paths": ["effect.txt"],
        "evidence": {"criterion_id": "C-1", "locator": "file:effect.txt#forged"},
    }
    response = peer.call("settle_effect", payload)
    assert _refusal(response) == "UNTYPED_BODY"


def test_a_verdict_field_is_named_as_authority_not_as_a_schema_mismatch(peer) -> None:
    payload = {
        "invocation_id": "inv-1", "tool": "file_writer", "effect_class": "RECONCILABLE_WRITE",
        "args_digest": "args-A", "binding_digest": _binding("file_writer", "args-A"),
        "outcome": "SUCCEEDED", "affected_paths": ["effect.txt"],
        "verdict": "PASS",
    }
    response = peer.call("settle_effect", payload)
    assert _refusal(response) == "FORBIDDEN_AUTHORITY_FIELD"


def test_the_forbidden_operation_names_are_still_unsayable(peer) -> None:
    """`record_evidence` / `accept_observation` name semantics the Guest does not own;
    they are not operations and never become refusals with a hint of a door."""
    for operation in ("record_evidence", "accept_observation", "record_event"):
        response = peer.call(operation, {})
        assert _refusal(response) == "UNKNOWN_HYPERCALL", operation


def test_the_wire_is_not_dualexportable_to_0_3(peer) -> None:
    """No compatibility fallback: a 0.3-labelled frame is a version mismatch even when
    every operation name would otherwise be legal."""
    response = peer.call("view", {"what": "COUNTERS"}, protocol="ZR-ABI/0.3")
    assert _refusal(response) == "VERSION_MISMATCH"

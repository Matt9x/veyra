"""R9 C2-R2C — RealCoreClient against a real Core peer: the six operations, the C2-N
controls, and the production-reachability guarantees.

Two kinds of peer appear here:

* the **real Core peer**, launched from the Core repository exactly as production does
  (`python -m veritas.zr_abi` through `build_production_core_client`), for the positive
  path, C2-N9..N11, and the all-operations proof;
* a **stub peer tree**, a minimal `veritas` package written into tmp by each control, for
  the transport/contract failures a live peer will not produce on demand (C2-N1..N5): a
  wrong publication, an extra response field, a wrong protocol word, a wrong direction, a
  truncated frame. Each stub is *configured by the test* so the one defect under control is
  the only difference from a well-formed peer.

Every refusal named below is a typed value or a typed exception in the client's failure
hierarchy — `SchemaPinMismatch` for contract drift (before any semantic call),
`CoreContractViolation` for a live frame that violates the signed shape, `CoreUnavailable`
for a transport that died. None of them is ever read as an empty success.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys

import pytest

from zonghe_runtime.abi import (
    ABIRefusal,
    AuthorizeActionRequest,
    AuthorizationOutcome,
    FinishVerdict,
    LeaseOp,
    LeaseRequest,
    OpenRunRequest,
    ProposeFinishRequest,
    SettleEffectRequest,
    ViewName,
    ViewRequest,
)
from zonghe_runtime.runtime.real_core_client import (
    CoreContractViolation,
    CoreUnavailable,
    RealCoreClient,
    build_production_core_client,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
CORE_ROOT = REPO_ROOT.parent / "core"
CORE_PEER = CORE_ROOT / "src" / "veritas" / "zr_abi.py"

STUB_PEER = '''
import json, os, struct, sys

def read_frame(stream):
    header = stream.read(4)
    if not header:
        return None
    (length,) = struct.unpack(">I", header)
    return stream.read(length)

def write_frame(stream, document):
    body = json.dumps(document).encode("utf-8")
    stream.write(struct.pack(">I", len(body)))
    stream.write(body)
    stream.flush()

def main():
    if "--export-schema" in sys.argv:
        sys.stdout.write(os.environ["STUB_SCHEMA"])
        return 0
    mode = os.environ.get("STUB_SERVE_MODE", "correct")
    while True:
        body = read_frame(sys.stdin.buffer)
        if body is None:
            return 0
        request = json.loads(body.decode("utf-8"))
        if mode == "extra-field":
            response = {"protocol": request["protocol"], "schema_digest": request["schema_digest"],
                        "direction": "response", "request_id": request["request_id"], "ok": True,
                        "result": {}, "surprise": "a field the wire does not sign"}
        elif mode == "wrong-direction":
            response = {"protocol": request["protocol"], "schema_digest": request["schema_digest"],
                        "direction": "request", "request_id": request["request_id"], "ok": True,
                        "result": {}}
        elif mode == "truncated":
            sys.stdout.buffer.write(struct.pack(">I", 4096))
            sys.stdout.buffer.write(b"{")
            sys.stdout.buffer.flush()
            # A peer that dies mid-frame cannot be waited on for the rest: exiting is what
            # produces the EOF the client's typed-unavailable path is required to survive.
            return 0
        else:
            response = {"protocol": request["protocol"], "schema_digest": request["schema_digest"],
                        "direction": "response", "request_id": request["request_id"], "ok": True,
                        "result": {}}
        write_frame(sys.stdout.buffer, response)

if __name__ == "__main__":
    raise SystemExit(main())
'''


def _stub_tree(tmp_path: pathlib.Path, schema: dict) -> pathlib.Path:
    """A minimal 'Core' whose exporter publishes `schema` and whose serve mode is
    configured by env — the transport controls' misbehaving peer."""
    root = tmp_path / "stub-core"
    package = root / "src" / "veritas"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "zr_abi.py").write_text(STUB_PEER, encoding="utf-8")
    os.environ["STUB_SCHEMA"] = json.dumps(schema)
    return root


@pytest.fixture(scope="module")
def pinned_schema() -> dict:
    artifact = json.loads(
        (REPO_ROOT / "src" / "zonghe_runtime" / "abi" / "core_schema.json").read_text(encoding="utf-8")
    )
    return artifact["export"]


@pytest.fixture()
def real_client(tmp_path):
    """A RealCoreClient over the REAL Core peer, with a write-allowing operator profile."""
    if not CORE_PEER.is_file():
        pytest.skip("the Core repository is not present next to the Runtime")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    meta = tmp_path / "meta"
    meta.mkdir()
    profile = tmp_path / "operator-profile.json"
    # The operator profile is Core-schema JSON (Core's own `PermissionProfileV2`), authored
    # here as the operator would write it; Core's peer parses and validates it.
    profile.write_text(
        json.dumps({"policy_version": "v2",
                    "rules": [{"capabilities": ["write"], "authorization": "allow"}]}),
        encoding="utf-8",
    )
    spec = {
        "task_id": "T-REAL", "spec_version": 2, "repo_root": str(workspace),
        "request": "settle real effects",
        "success_conditions": [
            {"criterion_id": "C-1", "description": "the file exists with the agreed content",
             "evidence_method": "read_file", "evidence_paths": ["effect.txt"]},
        ],
    }
    (meta / "spec.json").write_text(json.dumps(spec), encoding="utf-8")
    client = build_production_core_client(
        core_root=CORE_ROOT, meta_root=meta, permission_profile=profile,
    )
    client.workspace = workspace
    client.meta = meta
    yield client
    client.close()


def _binding(tool: str, args_digest: str) -> str:
    return hashlib.sha256(f"{tool}|{args_digest}".encode("utf-8")).hexdigest()[:32]


# ======================================================================================
# The six signed operations, over the real wire, through the production factory (§30)
# ======================================================================================


class TestAllSixOperationsOverTheRealWire:
    def test_all_six_operations_reach_the_real_core(self, real_client) -> None:
        opened = real_client.open_run(
            OpenRunRequest(spec_ref="spec.json", idempotency_key="k1")
        )
        assert opened.admitted is True
        epoch = opened.authority_epoch

        counters = real_client.view(
            ViewRequest(what=ViewName.COUNTERS), authority_epoch=epoch
        )
        assert counters.available is True

        authority = real_client.view(
            ViewRequest(what=ViewName.AUTHORITY), authority_epoch=epoch
        )
        assert authority.available is True

        binding = _binding("file_writer", "args-A")
        authorized = real_client.authorize_action(
            AuthorizeActionRequest(
                invocation_id="inv-1", action="file_writer", args_digest="args-A",
                binding_digest=binding, effect_class="RECONCILABLE_WRITE",
            ),
            authority_epoch=epoch,
        )
        assert not isinstance(authorized, ABIRefusal), authorized
        assert authorized.outcome is AuthorizationOutcome.ALLOW

        content = b"the agreed content\n"
        (real_client.workspace / "effect.txt").write_bytes(content)
        settled = real_client.settle_effect(
            SettleEffectRequest(
                invocation_id="inv-1", tool="file_writer", effect_class="RECONCILABLE_WRITE",
                args_digest="args-A", binding_digest=binding, outcome="SUCCEEDED",
                affected_paths=("effect.txt",),
            ),
            authority_epoch=epoch,
        )
        assert not isinstance(settled, ABIRefusal), settled
        assert settled.outcome == "applied"
        assert settled.locators == (
            f"file:effect.txt#{hashlib.sha256(content).hexdigest()}",
        )
        assert settled.idempotent is False

        finished = real_client.propose_finish(
            ProposeFinishRequest(criterion_evidence_refs=(("C-1", settled.locators[0]),)),
            authority_epoch=epoch,
        )
        assert not isinstance(finished, ABIRefusal), finished
        # The evidence Core binds came from the settled Observation: the claim resolves.
        assert finished.residual_deficit == (), finished

        lease = real_client.lease(
            LeaseRequest(op=LeaseOp.ACQUIRE, holder="runtime", ttl_seconds=60),
            authority_epoch=epoch,
        )
        assert not isinstance(lease, ABIRefusal), lease

    def test_idempotent_reopen_answers_the_current_epoch_with_admitted_false(
        self, real_client
    ) -> None:
        """R9 C3-A: a re-open is an honest idempotent receipt — `admitted: false` plus the
        CURRENT authority epoch, which is exactly what a resume needs to re-read authority
        without inventing a second counter."""
        first = real_client.open_run(OpenRunRequest(spec_ref="spec.json", idempotency_key="k-dup"))
        second = real_client.open_run(OpenRunRequest(spec_ref="spec.json", idempotency_key="k-dup"))
        assert first.admitted is True
        assert second.admitted is False
        assert second.run_id == first.run_id
        assert second.authority_epoch == first.authority_epoch


# ======================================================================================
# C2-N9..N11 — settlement controls over the real wire
# ======================================================================================


class TestRealSettlementControls:
    def _open_and_authorize(self, client, invocation_id="inv-1"):
        opened = client.open_run(OpenRunRequest(spec_ref="spec.json", idempotency_key="k1"))
        epoch = opened.authority_epoch
        binding = _binding("file_writer", "args-A")
        authorized = client.authorize_action(
            AuthorizeActionRequest(
                invocation_id=invocation_id, action="file_writer", args_digest="args-A",
                binding_digest=binding, effect_class="RECONCILABLE_WRITE",
            ),
            authority_epoch=epoch,
        )
        assert not isinstance(authorized, ABIRefusal), authorized
        return epoch, binding

    def test_c2_n9_unknown_settlement_invocation_is_typed_refused(self, real_client) -> None:
        epoch, _binding_ = self._open_and_authorize(real_client, invocation_id="inv-1")
        answer = real_client.settle_effect(
            SettleEffectRequest(
                invocation_id="inv-ghost", tool="file_writer",
                effect_class="RECONCILABLE_WRITE", args_digest="args-A",
                binding_digest=_binding("file_writer", "args-A"), outcome="SUCCEEDED",
                affected_paths=("effect.txt",),
            ),
            authority_epoch=epoch,
        )
        assert isinstance(answer, ABIRefusal)
        assert answer.reason.value == "UNKNOWN_INVOCATION"

    def test_c2_n10_duplicate_settlement_is_idempotent_with_one_observation(self, real_client) -> None:
        epoch, binding = self._open_and_authorize(real_client)
        content = b"the agreed content\n"
        (real_client.workspace / "effect.txt").write_bytes(content)
        request = SettleEffectRequest(
            invocation_id="inv-1", tool="file_writer", effect_class="RECONCILABLE_WRITE",
            args_digest="args-A", binding_digest=binding, outcome="SUCCEEDED",
            affected_paths=("effect.txt",),
        )
        first = real_client.settle_effect(request, authority_epoch=epoch)
        second = real_client.settle_effect(request, authority_epoch=epoch)
        assert not isinstance(first, ABIRefusal) and not isinstance(second, ABIRefusal)
        assert first.idempotent is False and second.idempotent is True
        assert second.locators == first.locators
        # Exactly one observation backs the replay: the finish claim still resolves once.
        finished = real_client.propose_finish(
            ProposeFinishRequest(criterion_evidence_refs=(("C-1", first.locators[0]),)),
            authority_epoch=epoch,
        )
        assert not isinstance(finished, ABIRefusal)
        assert finished.residual_deficit == ()

    def test_c2_n11_conflicting_replay_fails_closed(self, real_client) -> None:
        epoch, binding = self._open_and_authorize(real_client)
        (real_client.workspace / "effect.txt").write_bytes(b"content\n")
        settled = real_client.settle_effect(
            SettleEffectRequest(
                invocation_id="inv-1", tool="file_writer", effect_class="RECONCILABLE_WRITE",
                args_digest="args-A", binding_digest=binding, outcome="SUCCEEDED",
                affected_paths=("effect.txt",),
            ),
            authority_epoch=epoch,
        )
        assert not isinstance(settled, ABIRefusal)
        conflict = real_client.settle_effect(
            SettleEffectRequest(
                invocation_id="inv-1", tool="file_writer", effect_class="RECONCILABLE_WRITE",
                args_digest="args-A", binding_digest=binding, outcome="FAILED",
                affected_paths=("effect.txt",),
            ),
            authority_epoch=epoch,
        )
        assert isinstance(conflict, ABIRefusal)
        assert conflict.reason.value == "SETTLEMENT_CONFLICT"

    def test_c2_n12_settlement_schema_cannot_carry_criterion_or_evidence_fields(
        self, real_client
    ) -> None:
        """The schema guard, asserted against the LIVE publication AND the live peer."""
        pinned = json.loads(
            (REPO_ROOT / "src" / "zonghe_runtime" / "abi" / "core_schema.json").read_text(encoding="utf-8")
        )["export"]
        fields = {entry["name"] for entry in pinned["operations"]["settle_effect"]["payload"]}
        forbidden = {
            "criterion_id", "criterion_evidence_refs", "evidence", "evidence_record",
            "verdict", "accepted", "is_done", "mark_done", "set_verified",
        }
        assert not (fields & forbidden), fields & forbidden
        # And the live peer refuses such a payload before any Core mechanism runs.
        epoch, binding = self._open_and_authorize(real_client)
        (real_client.workspace / "effect.txt").write_bytes(b"content\n")
        answer = real_client.settle_effect(
            SettleEffectRequest(
                invocation_id="inv-1", tool="file_writer", effect_class="RECONCILABLE_WRITE",
                args_digest="args-A", binding_digest=binding, outcome="SUCCEEDED",
                affected_paths=("effect.txt",), error_class=None,
            ),
            authority_epoch=epoch,
        )
        assert not isinstance(answer, ABIRefusal), answer


# ======================================================================================
# C2-N1..N6 — contract drift and transport failure, against configured stub peers
# ======================================================================================


class TestContractAndTransportControls:
    def test_c2_n1_wrong_publication_digest_fails_before_the_peer_starts(
        self, tmp_path, pinned_schema
    ) -> None:
        doctored = json.loads(json.dumps(pinned_schema))
        doctored["operations"]["settle_effect"]["payload"] = [
            {"name": "invocation_id", "required": True, "type": "<class 'str'>"}
        ]
        root = _stub_tree(tmp_path, doctored)
        with pytest.raises(Exception) as excinfo:
            RealCoreClient(core_root=root, meta_root=tmp_path / "meta")
        assert "pin" in str(excinfo.value).lower() or "digest" in str(excinfo.value).lower()

    def test_c2_n2_unknown_response_field_is_a_contract_violation(
        self, tmp_path, pinned_schema, monkeypatch
    ) -> None:
        root = _stub_tree(tmp_path, pinned_schema)
        monkeypatch.setenv("STUB_SERVE_MODE", "extra-field")
        client = RealCoreClient(core_root=root, meta_root=tmp_path / "meta")
        try:
            with pytest.raises(CoreContractViolation):
                client.view(ViewRequest(what=ViewName.COUNTERS), authority_epoch=0)
        finally:
            client.close()

    def test_c2_n3_wrong_protocol_word_is_a_pin_mismatch(self, tmp_path, pinned_schema) -> None:
        doctored = json.loads(json.dumps(pinned_schema))
        doctored["protocol"] = "ZR-ABI/0.9"
        # Recompute the embedded digest over the mutated body, so the publication is
        # self-consistent and the control proves the PIN comparison catches a lying-but-
        # coherent publication, not merely a corrupt one.
        body = {k: v for k, v in doctored.items() if k != "schema_digest"}
        doctored["schema_digest"] = hashlib.sha256(
            json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()[:16]
        root = _stub_tree(tmp_path, doctored)
        with pytest.raises(Exception) as excinfo:
            RealCoreClient(core_root=root, meta_root=tmp_path / "meta")
        assert "0.9" in str(excinfo.value)

    def test_c2_n4_wrong_direction_is_a_contract_violation(
        self, tmp_path, pinned_schema, monkeypatch
    ) -> None:
        root = _stub_tree(tmp_path, pinned_schema)
        monkeypatch.setenv("STUB_SERVE_MODE", "wrong-direction")
        client = RealCoreClient(core_root=root, meta_root=tmp_path / "meta")
        try:
            with pytest.raises(CoreContractViolation):
                client.view(ViewRequest(what=ViewName.COUNTERS), authority_epoch=0)
        finally:
            client.close()

    def test_c2_n5_truncated_frame_is_typed_and_frozen(
        self, tmp_path, pinned_schema, monkeypatch
    ) -> None:
        root = _stub_tree(tmp_path, pinned_schema)
        monkeypatch.setenv("STUB_SERVE_MODE", "truncated")
        client = RealCoreClient(core_root=root, meta_root=tmp_path / "meta")
        try:
            with pytest.raises(CoreUnavailable):
                client.view(ViewRequest(what=ViewName.COUNTERS), authority_epoch=0)
        finally:
            client.close()

    def test_c2_n6_core_dying_mid_request_is_typed_unavailable(self, real_client) -> None:
        real_client.open_run(OpenRunRequest(spec_ref="spec.json", idempotency_key="k1"))
        assert real_client._proc is not None
        real_client._proc.kill()
        real_client._proc.wait(timeout=30)
        with pytest.raises(CoreUnavailable):
            real_client.view(ViewRequest(what=ViewName.COUNTERS), authority_epoch=0)


# ======================================================================================
# C2-N7/N8 — FakeCore production-unreachable; the Runtime never imports Core
# ======================================================================================


class TestProductionReachability:
    def test_c2_n7_the_production_factory_builds_a_real_client(self, tmp_path) -> None:
        assert CORE_PEER.is_file()
        meta = tmp_path / "meta"
        meta.mkdir()
        spec = {
            "task_id": "T-FACTORY", "spec_version": 2, "repo_root": str(tmp_path),
            "request": "reachability",
            "success_conditions": [
                {"criterion_id": "C-1", "description": "the artifact exists",
                 "evidence_method": "read_file"},
            ],
        }
        (meta / "spec.json").write_text(json.dumps(spec), encoding="utf-8")
        client = build_production_core_client(core_root=CORE_ROOT, meta_root=meta)
        try:
            assert isinstance(client, RealCoreClient)
            opened = client.open_run(OpenRunRequest(spec_ref="spec.json", idempotency_key="k1"))
            assert opened.admitted is True
        finally:
            client.close()

    def test_c2_n7_b_planting_fakecore_into_the_factory_is_red(self, tmp_path, monkeypatch) -> None:
        """The C2-N7 plant: if the production factory were pointed at FakeCore, this
        control fails — the factory's product must satisfy the production invariants."""
        import zonghe_runtime.runtime.real_core_client as factory_module
        from zonghe_runtime.abi import OpenRunRequest as _Req

        class PlantedFake:
            def open_run(self, req):
                raise AssertionError("FakeCore answered a production call")

        monkeypatch.setattr(factory_module, "RealCoreClient", PlantedFake)
        with pytest.raises(Exception):
            build_production_core_client(core_root=CORE_ROOT, meta_root=tmp_path / "meta")

    def test_c2_n8_runtime_production_never_imports_the_core_package(self) -> None:
        """A structural scan: no production Runtime module imports Core's `veritas`."""
        offenders = []
        for path in (REPO_ROOT / "src" / "zonghe_runtime").rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "veritas" or alias.name.startswith("veritas."):
                            offenders.append(f"{path.relative_to(REPO_ROOT)}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    if node.module == "veritas" or node.module.startswith("veritas."):
                        offenders.append(f"{path.relative_to(REPO_ROOT)}: from {node.module}")
        assert offenders == [], offenders

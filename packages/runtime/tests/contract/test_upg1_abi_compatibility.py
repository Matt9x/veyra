"""Closed ABI publication/framing controls, without a Core subprocess.

These component controls supplement the actual peer tests in native_client.
They deliberately import the current Core publication; no historical pin is
accepted and no old adapter is selected after a mismatch.
"""
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import queue
import threading
from types import SimpleNamespace

import pytest

from zonghe_runtime.runtime import real_core_client_v05 as native


CORE_ROOT = Path(__file__).resolve().parents[2].parent / "core"


@pytest.fixture
def publication(monkeypatch):
    monkeypatch.syspath_prepend(str(CORE_ROOT / "src"))
    from veritas import zr_abi_v05 as core
    return dict(
        protocol=core.PROTOCOL_VERSION,
        schema_digest=core.SCHEMA_DIGEST,
        operations={key: value.model_json_schema() for key, value in core.MODELS.items()},
        responses={key: value.model_json_schema() for key, value in core.RESPONSES.items()},
    )


def digest_of(publication):
    return hashlib.sha256(json.dumps(
        dict(operations=publication["operations"], responses=publication["responses"]),
        sort_keys=True, separators=(",", ":"),
    ).encode()).hexdigest()


def test_current_core_publication_and_client_pin_agree(publication):
    assert publication["protocol"] == native.PROTOCOL == "ZR-ABI/0.5"
    assert digest_of(publication) == publication["schema_digest"] == native.SCHEMA_DIGEST


@pytest.mark.parametrize("mutation", ["legacy_protocol", "wrong_pin", "changed_contract", "bad_json"])
def test_unqualified_publication_never_launches_interactive_peer(
    tmp_path, monkeypatch, publication, mutation,
):
    document = deepcopy(publication)
    if mutation == "legacy_protocol":
        document["protocol"] = "ZR-ABI/0.4"
    elif mutation == "wrong_pin":
        document["schema_digest"] = "0" * 64
    elif mutation == "changed_contract":
        document["operations"]["unreviewed_operation"] = {"type": "object"}
    wire = b"not-json" if mutation == "bad_json" else json.dumps(document).encode()
    probes = []
    launches = []

    def probe(_client, args):
        probes.append(tuple(args))
        if args[0] == "-c":
            return str((CORE_ROOT / "src/veritas/zr_abi_v05.py").resolve()).encode()
        assert args == ["-m", "veritas.zr_abi_v05", "--export-schema"]
        return wire

    def forbidden_launch(*args, **kwargs):
        launches.append((args, kwargs))
        raise AssertionError("An unqualified ABI must not start the peer")

    monkeypatch.setattr(native.RealCoreClientV05, "_run_process", probe)
    monkeypatch.setattr(native.subprocess, "Popen", forbidden_launch)
    with pytest.raises(native.CoreContractViolation):
        native.RealCoreClientV05(
            core_root=CORE_ROOT, meta_root=tmp_path / "state",
            host_config=tmp_path / "unused-host.json",
        )
    assert len(probes) == 2
    assert launches == []


def component_client(response):
    client = native.RealCoreClientV05.__new__(native.RealCoreClientV05)
    writer = io.BytesIO()
    client._proc = SimpleNamespace(stdin=writer, poll=lambda: None)
    client._responses = queue.Queue()
    client._responses.put(response)
    client._lock = threading.RLock()
    client._seq = 0
    client._timeout = 1
    closed = []

    def close():
        closed.append(True)
        client._proc = None

    client.close = close
    return client, writer, closed


def response_document():
    return dict(
        protocol=native.PROTOCOL, schema_digest=native.SCHEMA_DIGEST,
        direction="response", request_id="v05-1", ok=True,
        result={"state": "UNKNOWN"},
    )


def test_matching_closed_envelope_preserves_unknown_without_fallback():
    document = response_document()
    client, writer, closed = component_client(document)
    assert client._rpc_document("acceptance_status", {}, 1) == document
    assert closed == []
    frame = writer.getvalue()
    assert int.from_bytes(frame[:4], "big") == len(frame[4:])
    request = json.loads(frame[4:])
    assert request["protocol"] == native.PROTOCOL
    assert request["schema_digest"] == native.SCHEMA_DIGEST
    assert request["authority_epoch"] == 1


@pytest.mark.parametrize("mutation", [
    "legacy_protocol", "wrong_pin", "wrong_request", "wrong_direction",
    "nonboolean_ok", "extra_field", "nonobject",
])
def test_mismatched_response_closes_channel_before_result_use(mutation):
    document = response_document()
    if mutation == "legacy_protocol":
        document["protocol"] = "ZR-ABI/0.4"
    elif mutation == "wrong_pin":
        document["schema_digest"] = "0" * 64
    elif mutation == "wrong_request":
        document["request_id"] = "foreign-request"
    elif mutation == "wrong_direction":
        document["direction"] = "request"
    elif mutation == "nonboolean_ok":
        document["ok"] = 1
    elif mutation == "extra_field":
        document["legacy_result"] = {"verdict": "PASS"}
    else:
        document = []
    client, _, closed = component_client(document)
    with pytest.raises(native.CoreContractViolation):
        client._rpc_document("acceptance_status", {}, 1)
    assert closed == [True]
    assert client._proc is None


def test_typed_refusal_does_not_become_success_or_legacy_dispatch():
    document = response_document()
    document.pop("result")
    document.update(ok=False, refusal={"code": "UNSUPPORTED_SCHEMA", "detail": "fixture"})
    client, _, closed = component_client(document)
    with pytest.raises(native.CoreV05Refused) as refusal:
        client._rpc("acceptance_status", {}, epoch=1)
    assert refusal.value.code == "UNSUPPORTED_SCHEMA"
    assert client._seq == 1
    assert closed == []

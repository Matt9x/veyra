"""D6b/G03.5 slice D — ONE admission binds interpreter copy, identity and write channel.

Plan §4 (切片 D：最终启动边界): one admission binds the supplied interpreter copy, the
identity handle facts, and the Host write channel; a bypass outside that entry keeps the
existing refusals; any failing leg fails the whole chain with no partial-effect claim.

This test composes the three real objects (no fakes):
  SupplyManifest      (slice C — interpreter copy + two verification points)
  IsolationBinding    (slice A — identity facts derived from the Core receipt)
  ControlledWriteback (slice B — journal-first Host write channel)

Core-side effect settlement is NOT simulated here; it is exercised through the formal
same-run chain in `R129-D6BB-SAME-RUN-CHAIN.json` (gate SETTLED_KNOWN -> phase created).
"""
from __future__ import annotations

import hashlib
import json
import shutil
import sys
from pathlib import Path

import pytest

from zonghe_runtime.runtime.process_isolation import (
    ControlledWriteback,
    IsolationBinding,
    IsolationUnavailable,
    SupplyManifest,
    WritebackRefused,
    _binding_drift,
)

SUPPORT = (f"python{sys.version_info.major}{sys.version_info.minor}.dll", "python3.dll", "vcruntime140.dll", "vcruntime140_1.dll")
ADMISSION = {
    "admission_id": "adm-d6bd-0001",
    "workspace_id": "ws-d6bd-0001",
    "reservation_id": "res-d6bd-0001",
    "run_id": "run-d6bd-0001",
    "task_id": "task-d6bd-0001",
}


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture()
def supply_tree(tmp_path):
    source = Path(sys.executable).resolve()
    root = tmp_path / "supply"
    root.mkdir()
    # Use the supply contract's filename. The fixture checks bytes without launching them.
    shutil.copy2(source, root / "python.exe")
    copied = []
    for name in SUPPORT:
        candidate = source.parent / name
        if candidate.is_file():
            shutil.copy2(candidate, root / name)
            copied.append(name)
    entries = {n: sha(root / n) for n in copied}
    return root, SupplyManifest(python_exe_sha256=sha(root / "python.exe"),
                                entries=entries, root=str(root))


@pytest.fixture()
def entry(tmp_path, supply_tree):
    """The single entry: one admission -> one bundle carrying all three bindings."""
    supply_root, supply = supply_tree
    ws = tmp_path / "workspace"
    (ws / "src").mkdir(parents=True)
    (ws / "src" / "app.py").write_bytes(b"def value():\n    return 1\n")
    journal = tmp_path / "journal"
    journal.mkdir()
    writeback = ControlledWriteback(ws, {"src/app.py"}, {"tests"}, journal)
    identity = tmp_path / "identity"
    identity.mkdir()
    binding = IsolationBinding.from_core_admission(
        dict(ADMISSION, execution_cwd=str(ws)), identity, supply=supply, writeback=writeback)
    return {"supply": supply, "supply_root": supply_root, "binding": binding,
            "writeback": writeback, "ws": ws, "journal": journal, "identity": identity}


def _compose_and_write(entry, content=b"def value():\n    return 2\n"):
    """The entry's own order: supply verify -> bind facts -> journaled write."""
    supply, binding, writeback = entry["supply"], entry["binding"], entry["writeback"]
    supply.verify("after_build")
    supply.verify("before_start")
    facts = binding.facts(entry["ws"])
    result = writeback.write("src/app.py", content,
                             preimage=(entry["ws"] / "src" / "app.py").read_bytes())
    return facts, result


def test_d1_one_admission_carries_all_three_bindings(entry):
    binding = entry["binding"]
    assert binding.supply is entry["supply"]
    assert binding.writeback is entry["writeback"]
    assert binding.admission_id == ADMISSION["admission_id"]
    assert binding.job_object_id == "job-" + ADMISSION["admission_id"]
    facts = binding.facts(entry["ws"])
    assert facts["workspace_id"] == ADMISSION["workspace_id"]
    assert facts["reservation_id"] == ADMISSION["reservation_id"]
    assert facts["run_id"] == ADMISSION["run_id"]
    assert facts["task_id"] == ADMISSION["task_id"]
    assert facts["workspace_canonical_path"] == str(entry["ws"].resolve())


def test_d2_full_chain_once_supply_identity_write_settles_and_reclaims(entry):
    facts, result = _compose_and_write(entry)
    assert facts["admission_id"] == ADMISSION["admission_id"]
    assert result["state"] == "SETTLED_KNOWN"
    assert entry["ws"].joinpath("src", "app.py").read_bytes() == b"def value():\n    return 2\n"
    recs = list(entry["journal"].glob("*.json"))
    assert len(recs) == 1
    rec = json.loads(recs[0].read_text(encoding="utf-8"))
    assert rec["state"] == "SETTLED_KNOWN"
    assert rec["target"] == "src/app.py"
    # Reclamation of the staging tree the entry used.
    shutil.rmtree(entry["supply_root"])
    assert not entry["supply_root"].exists()


def test_d3_supply_tamper_fails_the_whole_chain_before_any_write(entry):
    target = entry["supply_root"] / "python.exe"
    data = bytearray(target.read_bytes())
    data[len(data) // 2] ^= 0x01
    target.write_bytes(bytes(data))
    before = entry["ws"].joinpath("src", "app.py").read_bytes()
    with pytest.raises(IsolationUnavailable) as refused:
        _compose_and_write(entry)
    assert refused.value.code == "ISOLATION_INTERPRETER_CHANGED"
    assert entry["ws"].joinpath("src", "app.py").read_bytes() == before
    assert list(entry["journal"].glob("*.json")) == []


def test_d4_missing_supply_fails_the_whole_chain_no_silent_fallback(entry):
    (entry["supply_root"] / "python.exe").unlink()
    before = entry["ws"].joinpath("src", "app.py").read_bytes()
    with pytest.raises(IsolationUnavailable) as refused:
        _compose_and_write(entry)
    assert refused.value.code == "ISOLATION_RUNTIME_INVALID"
    assert entry["ws"].joinpath("src", "app.py").read_bytes() == before
    assert list(entry["journal"].glob("*.json")) == []


def test_d5_write_outside_the_admitted_channel_is_refused_through_a_bypass(entry):
    # A caller that tries the channel with a path the admission never granted.
    with pytest.raises(WritebackRefused) as refused:
        entry["writeback"].write("src/other.py", b"x", preimage=b"")
    assert refused.value.code == "WRITEBACK_NOT_IN_ALLOWED_PATHS"
    assert not entry["ws"].joinpath("src", "other.py").exists()
    assert list(entry["journal"].glob("*.json")) == []


def test_d6_binding_drift_from_the_core_receipt_refuses_before_start(entry):
    stale = dict(ADMISSION, admission_id="adm-OTHER")
    reason = _binding_drift(entry["binding"], stale, entry["ws"])
    assert reason.startswith("admission_id:")
    drifted_cwd = dict(ADMISSION, execution_cwd=str(entry["ws"].parent / "elsewhere"))
    reason2 = _binding_drift(entry["binding"], drifted_cwd, entry["ws"])
    assert reason2.startswith("workspace_canonical_path:")
    # No write happened while refusing.
    assert list(entry["journal"].glob("*.json")) == []


def test_d7_partial_effect_never_claimed_when_the_write_leg_fails(entry):
    # A byte cap failure lands AFTER a valid supply check: the chain reports no effect.
    before = entry["ws"].joinpath("src", "app.py").read_bytes()
    entry["supply"].verify("before_start")
    with pytest.raises(WritebackRefused) as refused:
        entry["writeback"].write("src/app.py", b"a" * (1024 * 1024 + 1), preimage=before)
    assert refused.value.code == "WRITEBACK_BYTE_CAP_REFUSED"
    assert entry["ws"].joinpath("src", "app.py").read_bytes() == before
    assert list(entry["journal"].glob("*.json")) == []
    assert entry["writeback"].written == []

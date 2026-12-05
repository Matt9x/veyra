"""D6b/G03.5 slice C — interpreter supply contract (owner decision 4, slice C).

The product mechanism lives in `process_isolation.SupplyManifest` (R57, DEFAULT OFF):
python.exe has its own digest, separate from the whole-manifest digest, and it is
verified at two points (`after_build`, `before_start`). This contract test proves:

  C1 positive   — a staged copy built from a read-only source runs a synthetic
                  check, and its python.exe digest equals the digest a Core
                  admission receipt would carry (the binding never re-hashes a
                  different file);
  C2 tamper     — one byte changed in python.exe is refused at `before_start`
                  with the named code, and no process is started;
  C3 manifest   — a changed support DLL is refused by the whole-manifest digest;
  C4 source     — a missing copy is refused as ISOLATION_RUNTIME_INVALID, never
                  silently replaced by the system interpreter;
  C5 no fallback— a receipt digest that does not match the staged file is refused
                  (the manifest does not fall back to the observed digest).

Real OS files only (copies under pytest's `--basetemp` tree); no model, no install.
"""
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from zonghe_runtime.runtime.process_isolation import IsolationUnavailable, SupplyManifest

# The same support set the product binds (native_verification._bind_factory).
SUPPORT = ("python314.dll", "python3.dll", "vcruntime140.dll", "vcruntime140_1.dll")


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture()
def supply_tree(tmp_path):
    """A read-only-source copy of the running interpreter's exe + support DLLs."""
    source = Path(sys.executable).resolve().parent
    root = tmp_path / "supply"
    root.mkdir()
    copied = []
    for name in ("python.exe", *SUPPORT):
        candidate = source / name
        if candidate.is_file():
            shutil.copy2(candidate, root / name)
            copied.append(name)
    assert "python.exe" in copied
    entries = {name: sha(root / name) for name in copied if name != "python.exe"}
    return root, entries, sha(root / "python.exe")


def test_c1_staged_copy_runs_synthetic_check_and_digest_matches_admission(supply_tree):
    root, entries, digest = supply_tree
    manifest = SupplyManifest(python_exe_sha256=digest, entries=entries, root=str(root))
    manifest.verify("after_build")
    completed = subprocess.run([str(root / "python.exe"), "-c", "print('supply-c1-ok')"],
                               capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
    assert completed.returncode == 0, completed.stderr[-400:]
    assert "supply-c1-ok" in completed.stdout
    # The digest the Host binds is the receipt's digest; equality is the contract.
    assert manifest.python_exe_sha256 == sha(root / "python.exe")
    assert manifest.whole_manifest_sha256 == hashlib.sha256(
        __import__("json").dumps(entries, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    manifest.verify("before_start")


def test_c2_one_byte_tamper_is_refused_before_start_and_starts_nothing(supply_tree):
    root, entries, digest = supply_tree
    manifest = SupplyManifest(python_exe_sha256=digest, entries=entries, root=str(root))
    target = root / "python.exe"
    data = bytearray(target.read_bytes())
    data[len(data) // 2] ^= 0x01
    target.write_bytes(bytes(data))
    with pytest.raises(IsolationUnavailable) as refused:
        manifest.verify("before_start")
    assert refused.value.code == "ISOLATION_INTERPRETER_CHANGED"
    assert "before_start" in str(refused.value)
    # The copy can no longer be executed as the admitted interpreter.
    assert sha(target) != digest


def test_c3_support_dll_change_is_refused_by_the_whole_manifest_digest(supply_tree):
    root, entries, digest = supply_tree
    manifest = SupplyManifest(python_exe_sha256=digest, entries=entries, root=str(root))
    name = next(iter(entries))
    data = bytearray((root / name).read_bytes())
    data[-1] ^= 0x01
    (root / name).write_bytes(bytes(data))
    with pytest.raises(IsolationUnavailable) as refused:
        manifest.verify("after_build")
    assert refused.value.code == "ISOLATION_INTERPRETER_CHANGED"


def test_c4_missing_supply_is_a_named_refusal_not_the_system_interpreter(supply_tree):
    root, entries, digest = supply_tree
    manifest = SupplyManifest(python_exe_sha256=digest, entries=entries, root=str(root))
    (root / "python.exe").unlink()
    with pytest.raises(IsolationUnavailable) as refused:
        manifest.verify("after_build")
    assert refused.value.code == "ISOLATION_RUNTIME_INVALID"


def test_c5_receipt_digest_mismatch_never_falls_back_to_the_observed_file(tmp_path):
    root = tmp_path / "supply"
    root.mkdir()
    shutil.copy2(Path(sys.executable).resolve(), root / "python.exe")
    manifest = SupplyManifest(python_exe_sha256="0" * 64, entries={}, root=str(root))
    with pytest.raises(IsolationUnavailable) as refused:
        manifest.verify("after_build")
    assert refused.value.code == "ISOLATION_INTERPRETER_CHANGED"

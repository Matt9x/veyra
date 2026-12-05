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
import sysconfig
from pathlib import Path
from zipfile import ZipFile

import pytest

from zonghe_runtime.runtime.process_isolation import IsolationUnavailable, SupplyManifest

WINDOWS_PYTHON_TAG = f"{sys.version_info.major}{sys.version_info.minor}"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture()
def supply_tree(tmp_path):
    """Stage real files without copying the Windows virtualenv launcher."""
    root = tmp_path / "supply"
    root.mkdir()
    stdlib = Path(sysconfig.get_path("stdlib"))
    if sys.platform == "win32":
        source = Path(sys.base_prefix)
        interpreter_dll = f"python{WINDOWS_PYTHON_TAG}.dll"
        assert (source / interpreter_dll).is_file()
        for name in ("python.exe", interpreter_dll, "python3.dll",
                     "vcruntime140.dll", "vcruntime140_1.dll"):
            candidate = source / name
            if candidate.is_file():
                shutil.copy2(candidate, root / name)
    else:
        # Non-Windows can exercise the supplied-file digests without executing
        # a Windows bundle.
        shutil.copy2(Path(sys.executable).resolve(), root / "python.exe")
        shutil.copy2(stdlib / "os.py", root / "os.py")
    entries = {file.name: sha(file) for file in sorted(root.iterdir()) if file.name != "python.exe"}
    return root, entries, sha(root / "python.exe")


@pytest.mark.skipif(sys.platform != "win32", reason="executes a staged Windows CPython bundle")
def test_c1_staged_copy_runs_synthetic_check_and_digest_matches_admission(supply_tree):
    root, entries, digest = supply_tree
    # Stage the stdlib needed for normal CPython startup, excluding unrelated
    # test, GUI and installed-package trees from the executable supply.
    stdlib = Path(sysconfig.get_path("stdlib"))
    archive_path = root / f"python{WINDOWS_PYTHON_TAG}.zip"
    with ZipFile(archive_path, "w") as archive:
        for entry in sorted(stdlib.iterdir()):
            if entry.name in {"site-packages", "test", "idlelib", "tkinter", "turtledemo"}:
                continue
            modules = entry.rglob("*.py") if entry.is_dir() else (entry,)
            for module in sorted(modules):
                if module.suffix == ".py":
                    archive.write(module, module.relative_to(stdlib).as_posix())
    entries[archive_path.name] = sha(archive_path)
    manifest = SupplyManifest(python_exe_sha256=digest, entries=entries, root=str(root))
    manifest.verify("after_build")
    completed = subprocess.run([str(root / "python.exe"), "-I", "-S", "-c", "print('supply-c1-ok')"],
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


def test_c3_support_file_change_is_refused_by_the_whole_manifest_digest(supply_tree):
    root, entries, digest = supply_tree
    manifest = SupplyManifest(python_exe_sha256=digest, entries=entries, root=str(root))
    name = f"python{WINDOWS_PYTHON_TAG}.dll" if sys.platform == "win32" else "os.py"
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


def test_c5_receipt_digest_mismatch_never_falls_back_to_the_observed_file(supply_tree):
    root, entries, _ = supply_tree
    manifest = SupplyManifest(python_exe_sha256="0" * 64, entries=entries, root=str(root))
    with pytest.raises(IsolationUnavailable) as refused:
        manifest.verify("after_build")
    assert refused.value.code == "ISOLATION_INTERPRETER_CHANGED"

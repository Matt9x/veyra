"""D6b/G03.5 -- the combination control window, inside the EXISTING isolation contract.

Runs the D6B-G03.5-SYSTEM-PERMISSION-PLAN-2026-11-11.md section-5 matrix over the four
dimensions with the mechanisms that already exist (no new system permission, no new
surface): the G03.4 process boundary (handle/identity binding, bounded launch, the
results/ write grant), the staged interpreter supply (dimension C, built by the window
recipe), and the workspace write containment.

  POS  full chain once: supply -> bounded launch -> isolated check -> results write-back
       -> identity receipt -> workspace byte-unchanged -> staging removed;
  NEG-1 CROSS: an out-of-bounds write attempted THROUGH the legal adapter entry (the
       isolated check itself tries the workspace source, an outside file read and write)
       -- refused inside the container, workspace unchanged, staging recovered;
  NEG-2 launch boundary: a staging tree swapped for a hardlink after the scan is refused
       before any process, and the staging parent is recovered empty;
  NEG-3 supply tamper: a staged file replaced after the scan is detected by the pre-start
       verify -- refusal, no process;
  NEG-4 supply missing: a policy naming a runtime root without python.exe is refused at
       composition -- no silent fallback to the host.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import subprocess

import pytest

from zonghe_runtime.runtime import process_isolation as iso
from zonghe_runtime.runtime.tool_adapters import RunTestsAdapter
from zonghe_runtime.runtime.tools import ToolInvocation

pytestmark = pytest.mark.skipif(os.name != "nt", reason="AppContainer and link semantics are Windows-only")


def _invocation(**args) -> ToolInvocation:
    return ToolInvocation(attempt_id="att-d6b", tool_id="run_tests", args_digest="digest-d6b",
                          args=dict(args))


def _tree(tmp_path: Path) -> Path:
    root = tmp_path / "workspace"
    (root / "src").mkdir(parents=True)
    (root / "tests").mkdir()
    (root / "src" / "app.py").write_text("value = 1\n", encoding="utf-8")
    (root / "tests" / "test_app.py").write_text("def test_app():\n    assert True\n", encoding="utf-8")
    return root


def _hash_tree(root: Path) -> dict:
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file()}


def _config(tmp_path: Path, runtime_root: Path) -> iso.IsolationConfig:
    staging = tmp_path / "staging-parent"
    staging.mkdir(exist_ok=True)
    return iso.IsolationConfig.from_host({"process_isolation": {
        "enabled": True, "runtime_root": str(runtime_root),
        "staging_parent": str(staging), "timeout_s": 120}})


@pytest.fixture
def runtime_root() -> Path:
    """Use the explicit interpreter copy configured for G03 isolation tests."""
    supplied = os.environ.get("ZONGHE_G03_RUNTIME")
    root = Path(supplied).expanduser().resolve() if supplied else None
    if root is None or not (root / "python.exe").is_file():
        pytest.skip("set ZONGHE_G03_RUNTIME to a dedicated interpreter copy")
    return root


def test_combination_positive_full_chain(tmp_path: Path, runtime_root: Path) -> None:
    """POS: supply -> bounded launch -> isolated check -> results write-back -> identity
    receipt -> workspace byte-unchanged -> staging recovered. One flow, four dimensions."""
    workspace = _tree(tmp_path)
    before = _hash_tree(workspace)
    adapter = RunTestsAdapter(workspace_root=workspace, isolation=iso.ProcessIsolation(
        _config(tmp_path, runtime_root)))
    outcome = adapter.invoke(_invocation(
        commands=[["pytest", "-q", "-p", "no:cacheprovider", "tests"]]))
    assert outcome.failed is False, outcome.payload
    # A. the identity receipt binds the isolated execution
    assert outcome.effect_receipt.startswith("run_tests:isolated:"), outcome.effect_receipt
    # B. the write-back stayed inside the grant: the workspace is byte-identical
    assert _hash_tree(workspace) == before
    # D. the bounded launch held and the check ran to completion
    assert "passed" in outcome.payload
    # recovery: the staging parent is empty -- the per-run copy is removed with its results
    assert sorted(p.name for p in (tmp_path / "staging-parent").iterdir()) == []


def test_cross_negative_out_of_bounds_write_via_legal_entry(tmp_path: Path, runtime_root: Path) -> None:
    """NEG-1/CROSS: through the LEGAL adapter entry, the isolated check attempts a
    workspace-source write, an outside-file write and an outside-file read. All three are
    refused inside the container; the workspace stays byte-identical and the staging
    parent is recovered."""
    workspace = _tree(tmp_path)
    outside = tmp_path / "outside-d6b.txt"
    outside.write_text("outside\n", encoding="utf-8")
    (workspace / "tests" / "test_d6b_escape.py").write_text(
        "import pathlib, pytest\n"
        "OUTSIDE = pathlib.Path(" + repr(str(outside)) + ")\n"
        "def test_cannot_write_workspace_source():\n"
        "    with pytest.raises(PermissionError):\n"
        "        pathlib.Path('src/app.py').write_text('contested')\n"
        "def test_cannot_write_outside_file():\n"
        "    with pytest.raises(PermissionError):\n"
        "        OUTSIDE.write_text('contested')\n"
        "def test_cannot_read_outside_file():\n"
        "    with pytest.raises(PermissionError):\n"
        "        OUTSIDE.read_text()\n",
        encoding="utf-8")
    before = _hash_tree(workspace)
    adapter = RunTestsAdapter(workspace_root=workspace, isolation=iso.ProcessIsolation(
        _config(tmp_path, runtime_root)))
    outcome = adapter.invoke(_invocation(
        commands=[["pytest", "-q", "-p", "no:cacheprovider", "tests/test_d6b_escape.py"]]))
    # The legal entry ran; the escapes were refused INSIDE the container (the check's own
    # PermissionError expectations passed), so the run itself is green.
    assert outcome.failed is False, outcome.payload
    assert "3 passed" in outcome.payload, outcome.payload
    assert outside.read_text(encoding="utf-8") == "outside\n"
    assert _hash_tree(workspace) == before
    assert sorted(p.name for p in (tmp_path / "staging-parent").iterdir()) == []


def test_launch_boundary_staging_swap_refused_before_process(tmp_path: Path, monkeypatch) -> None:
    """NEG-2: a staged file swapped for a hardlink after the scan is refused before any
    process; the staging parent is recovered empty."""
    workspace = _tree(tmp_path)
    staging_parent = tmp_path / "staging-parent"
    staging_parent.mkdir()
    config = iso.IsolationConfig(enabled=True, runtime_root=tmp_path / "unused-runtime",
                                 staging_parent=staging_parent, timeout_s=60)
    runner = iso.ProcessIsolation(config)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "hard.txt").write_text("hardlink target\n", encoding="utf-8")
    real_scan = iso.scan
    calls = {"n": 0, "linked": False}

    def scan_then_swap(root):
        result = real_scan(root)
        calls["n"] += 1
        if calls["n"] == 1:
            victim = root / "src" / "app.py"
            victim.unlink()
            completed = subprocess.run(
                ["cmd", "/c", "mklink", "/H", str(victim), str(outside / "hard.txt")],
                capture_output=True, text=True, encoding="utf-8", errors="replace")
            calls["linked"] = completed.returncode == 0 and os.path.lexists(victim)
        return result

    monkeypatch.setattr(iso, "scan", scan_then_swap)
    with pytest.raises(iso.IsolationError):
        runner.run(workspace, [["pytest", "-q", "tests"]], ".")
    assert calls["n"] == 1, "the pre-start scan must run exactly once before the refusal"
    if not calls["linked"]:
        pytest.skip("this host cannot create the hardlink the control needs")
    assert sorted(p.name for p in staging_parent.iterdir()) == []


def test_interpreter_supply_tamper_detected_before_process(tmp_path: Path, monkeypatch) -> None:
    """NEG-3 tamper: a staged file replaced after the scan is detected by the pre-start
    verify -- refusal, no process, staging recovered."""
    workspace = _tree(tmp_path)
    staging_parent = tmp_path / "staging-parent"
    staging_parent.mkdir()
    config = iso.IsolationConfig(enabled=True, runtime_root=tmp_path / "unused-runtime",
                                 staging_parent=staging_parent, timeout_s=120)
    runner = iso.ProcessIsolation(config)
    real_scan = iso.scan
    calls = {"n": 0}

    def scan_then_tamper(root):
        result = real_scan(root)
        calls["n"] += 1
        if calls["n"] == 1:
            victim = root / "src" / "app.py"
            victim.write_bytes(victim.read_bytes() + b"# tampered\n")
        return result

    import unittest.mock as mock
    with mock.patch.object(iso, "scan", scan_then_tamper):
        with pytest.raises(iso.IsolationError):
            runner.run(workspace, [["pytest", "-q", "tests"]], ".")
    assert calls["n"] == 1
    assert sorted(p.name for p in staging_parent.iterdir()) == []


def test_interpreter_supply_missing_source_refused(tmp_path: Path) -> None:
    """NEG-4 missing supply: a policy naming a runtime root without python.exe is refused
    at composition -- no silent fallback to the host, nothing runs."""
    workspace = _tree(tmp_path)
    staging_parent = tmp_path / "staging-parent"
    staging_parent.mkdir()
    with pytest.raises(iso.IsolationError, match="ISOLATION_RUNTIME_INVALID"):
        _config(tmp_path, tmp_path / "runtime-root-that-does-not-exist")
    # nothing ran: the staging parent stays empty
    assert sorted(p.name for p in staging_parent.iterdir()) == []

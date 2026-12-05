"""D6b/G03.5 -- R21 matrix-correction controls, inside the EXISTING isolation contract.

R20's combination window (r20-d6b-combination-20261111, 5/5 archived unchanged) mislabeled two
matrix cells. The R20-STAGE-PROBE measured what actually happens:

  * R20 NEG-2 ("launch boundary staging swap") and NEG-3 ("supply tamper") BOTH swap a file in
    the SOURCE workspace after the FIRST scan, so the refusal lands at MATERIALIZE
    (SOURCE_LINK_COUNT_CHANGED / SOURCE_CHANGED_SINCE_SCAN) -- one scan, zero pre-start verifies,
    zero launches. They are source-workspace-drift negatives, not a staging pre-start gate and
    not interpreter-supply tamper.

This file keeps those source-drift negatives with their CORRECT labels and exact refusal codes
+ reached stage, and adds the two cells R20 never actually exercised:

  * the genuine STAGING pre-start refusal (a staged file swapped after the staging scan ->
    STAGING_CHANGED_BEFORE_START, no process), and
  * the Core interpreter-digest refusal lives in Core tests/test_g03_isolated_admission.py
    (ISOLATION_INTERPRETER_CHANGED at admission, zero admission rows).

POS and the cross negative are strengthened: both explicitly assert ``outcome_unknown is False``
and read the legal results write / actual argv / staged cwd / exit code / survivors / reclamation
from the ORIGINAL IsolatedRun receipt (captured by a test-side observer, no product change).
The missing-supply ISOLATION_RUNTIME_INVALID composition refusal is retained.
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
    return ToolInvocation(attempt_id="att-r21", tool_id="run_tests", args_digest="digest-r21",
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


@pytest.fixture
def runtime_root() -> Path:
    """Use the explicit interpreter copy configured for G03 isolation tests."""
    supplied = os.environ.get("ZONGHE_G03_RUNTIME")
    root = Path(supplied).expanduser().resolve() if supplied else None
    if root is None or not (root / "python.exe").is_file():
        pytest.skip("set ZONGHE_G03_RUNTIME to a dedicated interpreter copy")
    return root


def _config(tmp_path: Path, runtime_root: Path) -> iso.IsolationConfig:
    staging = tmp_path / "staging-parent"
    staging.mkdir(exist_ok=True)
    return iso.IsolationConfig.from_host({"process_isolation": {
        "enabled": True, "runtime_root": str(runtime_root),
        "staging_parent": str(staging), "timeout_s": 120}})


class _RecordingIsolation:
    """Test-side observer: delegates to the real boundary and keeps the ORIGINAL IsolatedRun."""

    def __init__(self, inner: iso.ProcessIsolation) -> None:
        self.inner = inner
        self.last_run: iso.IsolatedRun | None = None

    def run(self, *args, **kwargs) -> iso.IsolatedRun:
        self.last_run = self.inner.run(*args, **kwargs)
        return self.last_run


def _mklink(kind: str, link: Path, target: Path) -> bool:
    completed = subprocess.run(["cmd", "/c", "mklink", kind, str(link), str(target)],
                               capture_output=True, text=True, encoding="utf-8", errors="replace")
    return completed.returncode == 0 and os.path.lexists(link)


# ======================================================================================
# Source-workspace drift -- the cells R20 NEG-2/NEG-3 actually hit, correctly labeled
# ======================================================================================


def test_source_hardlink_drift_refused_at_materialize(tmp_path: Path, monkeypatch) -> None:
    """R20 NEG-2 corrected: a SOURCE file swapped for a hardlink after the workspace scan is
    refused at MATERIALIZE with SOURCE_LINK_COUNT_CHANGED -- before any staging scan, ACL grant,
    profile or process. Stage proof: exactly one scan, no pre-start verify, no launch."""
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
    real_verify = iso.verify_unchanged
    calls = {"scan": 0, "verify": 0, "launch": 0, "linked": False}

    def scan_then_swap(root):
        result = real_scan(root)
        calls["scan"] += 1
        if calls["scan"] == 1:  # the WORKSPACE scan -> drift in the source tree
            victim = root / "src" / "app.py"
            victim.unlink()
            calls["linked"] = _mklink("/H", victim, outside / "hard.txt")
        return result

    def count_verify(scanned):
        calls["verify"] += 1
        return real_verify(scanned)

    def forbid_launch(self, *a, **k):  # pragma: no cover - the assertion is that it is not called
        calls["launch"] += 1
        raise AssertionError("a process was created for a drifted source tree")

    monkeypatch.setattr(iso, "scan", scan_then_swap)
    monkeypatch.setattr(iso, "verify_unchanged", count_verify)
    monkeypatch.setattr(iso.ProcessIsolation, "_launch", forbid_launch)
    with pytest.raises(iso.StageRefused) as refused:
        runner.run(workspace, [["pytest", "-q", "tests"]], ".")
    if not calls["linked"]:
        pytest.skip("this host cannot create the hardlink the control needs")
    assert refused.value.code == "SOURCE_LINK_COUNT_CHANGED"
    assert calls["scan"] == 1, "refusal must land at materialize, before the staging scan"
    assert calls["verify"] == 0, "the pre-start verify is never reached"
    assert calls["launch"] == 0
    assert sorted(p.name for p in staging_parent.iterdir()) == []


def test_source_content_drift_refused_at_materialize(tmp_path: Path, monkeypatch) -> None:
    """R20 NEG-3 corrected: SOURCE content tampered after the workspace scan is refused at
    MATERIALIZE with SOURCE_CHANGED_SINCE_SCAN -- not interpreter-supply tamper, not the
    pre-start verify. Stage proof: one scan, no verify, no launch."""
    workspace = _tree(tmp_path)
    staging_parent = tmp_path / "staging-parent"
    staging_parent.mkdir()
    config = iso.IsolationConfig(enabled=True, runtime_root=tmp_path / "unused-runtime",
                                 staging_parent=staging_parent, timeout_s=60)
    runner = iso.ProcessIsolation(config)
    real_scan = iso.scan
    real_verify = iso.verify_unchanged
    calls = {"scan": 0, "verify": 0, "launch": 0}

    def scan_then_tamper(root):
        result = real_scan(root)
        calls["scan"] += 1
        if calls["scan"] == 1:
            victim = root / "src" / "app.py"
            victim.write_bytes(victim.read_bytes() + b"# tampered\n")
        return result

    def count_verify(scanned):
        calls["verify"] += 1
        return real_verify(scanned)

    def forbid_launch(self, *a, **k):  # pragma: no cover
        calls["launch"] += 1
        raise AssertionError("a process was created for a drifted source tree")

    monkeypatch.setattr(iso, "scan", scan_then_tamper)
    monkeypatch.setattr(iso, "verify_unchanged", count_verify)
    monkeypatch.setattr(iso.ProcessIsolation, "_launch", forbid_launch)
    with pytest.raises(iso.StageRefused) as refused:
        runner.run(workspace, [["pytest", "-q", "tests"]], ".")
    assert refused.value.code == "SOURCE_CHANGED_SINCE_SCAN"
    assert calls["scan"] == 1
    assert calls["verify"] == 0
    assert calls["launch"] == 0
    assert sorted(p.name for p in staging_parent.iterdir()) == []


# ======================================================================================
# The genuine staging pre-start gate -- the cell R20 claimed but never reached
# ======================================================================================


def test_staging_drift_refused_before_launch(
    tmp_path: Path, monkeypatch, runtime_root: Path,
) -> None:
    """A STAGED file swapped for a hardlink after the STAGING scan (the second scan) is refused
    by the pre-start verify with STAGING_CHANGED_BEFORE_START -- no process is created, and the
    staging parent is recovered empty. Stage proof: two scans, the pre-start verify ran, no launch."""
    workspace = _tree(tmp_path)
    staging_parent = tmp_path / "staging-parent"
    staging_parent.mkdir()
    config = iso.IsolationConfig(enabled=True, runtime_root=runtime_root,
                                 staging_parent=staging_parent, timeout_s=60)
    runner = iso.ProcessIsolation(config)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "hard.txt").write_text("hardlink target\n", encoding="utf-8")
    real_scan = iso.scan
    real_verify = iso.verify_unchanged
    calls = {"scan": 0, "verify": 0, "launch": 0, "linked": False}

    def scan_then_swap(root):
        result = real_scan(root)
        calls["scan"] += 1
        if calls["scan"] == 2:  # the STAGING scan -> drift in the staged copy
            victim = root / "src" / "app.py"
            victim.unlink()
            calls["linked"] = _mklink("/H", victim, outside / "hard.txt")
        return result

    def count_verify(scanned):
        calls["verify"] += 1
        return real_verify(scanned)

    def forbid_launch(self, *a, **k):  # pragma: no cover
        calls["launch"] += 1
        raise AssertionError("a process was created for a changed staging tree")

    monkeypatch.setattr(iso, "scan", scan_then_swap)
    monkeypatch.setattr(iso, "verify_unchanged", count_verify)
    monkeypatch.setattr(iso.ProcessIsolation, "_launch", forbid_launch)
    with pytest.raises(iso.StageRefused) as refused:
        runner.run(workspace, [["pytest", "-q", "tests"]], ".")
    if not calls["linked"]:
        pytest.skip("this host cannot create the hardlink the control needs")
    assert refused.value.code == "STAGING_CHANGED_BEFORE_START"
    assert calls["scan"] >= 2, "the workspace scan and the staging scan both ran"
    assert calls["verify"] >= 1, "the pre-start verify is the refusing stage"
    assert calls["launch"] == 0
    assert sorted(p.name for p in staging_parent.iterdir()) == []


# ======================================================================================
# Missing supply -- retained from R20 NEG-4
# ======================================================================================


def test_missing_supply_refused_at_composition(tmp_path: Path) -> None:
    """A policy naming a runtime root without python.exe is refused at CONFIG COMPOSITION with
    ISOLATION_RUNTIME_INVALID -- no silent host fallback, nothing runs."""
    _tree(tmp_path)
    staging_parent = tmp_path / "staging-parent"
    staging_parent.mkdir()
    with pytest.raises(iso.IsolationError, match="ISOLATION_RUNTIME_INVALID"):
        _config(tmp_path, tmp_path / "runtime-root-that-does-not-exist")
    assert sorted(p.name for p in staging_parent.iterdir()) == []


# ======================================================================================
# POS and cross negative -- strengthened with outcome_unknown=False + original receipt facts
# ======================================================================================


_RESULTS_PAYLOAD = "d6b-r21-legal-results-write\n"
_RESULTS_SHA = hashlib.sha256(_RESULTS_PAYLOAD.encode("utf-8")).hexdigest()


def test_positive_full_chain_receipt_facts(tmp_path: Path, runtime_root: Path) -> None:
    """POS: supply -> bounded launch -> isolated check -> legal results write -> identity receipt
    -> workspace byte-unchanged -> staging recovered. Explicitly NOT unknown; the legal write,
    actual argv, staged cwd, exit code, survivors and reclamation are read from the ORIGINAL
    IsolatedRun receipt."""
    workspace = _tree(tmp_path)
    (workspace / "tests" / "test_results_write.py").write_text(
        "import hashlib, pathlib\n"
        "def test_legal_results_write():\n"
        "    p = pathlib.Path('results') / 'marker.txt'\n"
        "    p.write_bytes(" + repr(_RESULTS_PAYLOAD.encode("utf-8")) + ")\n"
        "    print('RESULTS_SHA=' + hashlib.sha256(p.read_bytes()).hexdigest())\n",
        encoding="utf-8")
    before = _hash_tree(workspace)
    recorder = _RecordingIsolation(iso.ProcessIsolation(_config(tmp_path, runtime_root)))
    adapter = RunTestsAdapter(workspace_root=workspace, isolation=recorder)
    outcome = adapter.invoke(_invocation(
        commands=[["pytest", "-q", "-s", "-p", "no:cacheprovider", "tests"]]))
    assert outcome.outcome_unknown is False, outcome.payload
    assert outcome.failed is False, outcome.payload
    assert outcome.effect_receipt.startswith("run_tests:isolated:"), outcome.effect_receipt
    run = recorder.last_run
    assert run is not None
    cmd = run.receipt["commands"][0]
    supply_python = str(runtime_root / "python.exe")
    assert cmd["argv"][:5] == [supply_python, "-I", "-B", "-m", "pytest"], cmd["argv"]
    assert cmd["exit"] == 0, cmd
    assert cmd["survivors"] == 0, cmd
    assert cmd["timed_out"] is False and cmd["cancelled"] is False
    assert cmd["process_id"] > 0
    assert run.reclaimed is True and run.survivors == 0
    assert run.staged_cwd != str(workspace)
    assert Path(run.staged_cwd).parent == tmp_path / "staging-parent"
    assert all(item["code"] == "OK" for item in run.receipt["cleanup"]), run.receipt["cleanup"]
    # the legal results write is proven by the child's own digest in the host-pinned stdout capture
    assert "RESULTS_SHA=" + _RESULTS_SHA in outcome.payload, outcome.payload
    assert "passed" in outcome.payload
    # the write stayed in staging: the workspace is byte-identical and gained no results/ tree
    assert _hash_tree(workspace) == before
    assert not (workspace / "results").exists()
    assert sorted(p.name for p in (tmp_path / "staging-parent").iterdir()) == []


def test_cross_negative_out_of_bounds_receipt_facts(tmp_path: Path, runtime_root: Path) -> None:
    """CROSS: through the LEGAL adapter entry the isolated check attempts a workspace-source
    write, an outside-file write and an outside-file read. All three are refused INSIDE the
    container; the run itself is green and explicitly NOT unknown; the original receipt records
    exit 0 / survivors 0 / reclamation; workspace and outside file unchanged; staging recovered."""
    workspace = _tree(tmp_path)
    outside = tmp_path / "outside-r21.txt"
    outside.write_text("outside\n", encoding="utf-8")
    (workspace / "tests" / "test_r21_escape.py").write_text(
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
    recorder = _RecordingIsolation(iso.ProcessIsolation(_config(tmp_path, runtime_root)))
    adapter = RunTestsAdapter(workspace_root=workspace, isolation=recorder)
    outcome = adapter.invoke(_invocation(
        commands=[["pytest", "-q", "-p", "no:cacheprovider", "tests/test_r21_escape.py"]]))
    assert outcome.outcome_unknown is False, outcome.payload
    assert outcome.failed is False, outcome.payload
    assert "3 passed" in outcome.payload, outcome.payload
    run = recorder.last_run
    assert run is not None
    cmd = run.receipt["commands"][0]
    assert cmd["exit"] == 0 and cmd["survivors"] == 0, cmd
    assert run.reclaimed is True and run.survivors == 0
    assert all(item["code"] == "OK" for item in run.receipt["cleanup"]), run.receipt["cleanup"]
    assert outside.read_text(encoding="utf-8") == "outside\n"
    assert _hash_tree(workspace) == before
    assert sorted(p.name for p in (tmp_path / "staging-parent").iterdir()) == []
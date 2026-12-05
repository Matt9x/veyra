"""G03.4 — the default-OFF process boundary for `run_tests`.

The controls are the window-D ones, ported: links are refused before any grant, a source swap
between scan and copy is refused, the pre-start verify detects a replaced tree, and the container
runs pytest while refusing an out-of-workspace read. The integration case needs a dedicated
interpreter copy (a copy is too slow to build per test), so it runs only when
`ZONGHE_G03_RUNTIME` points at one; the rest run everywhere on Windows.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from zonghe_runtime.runtime import process_isolation as iso
from zonghe_runtime.runtime.tool_adapters import RunTestsAdapter
from zonghe_runtime.runtime.tools import ToolInvocation


pytestmark = pytest.mark.skipif(os.name != "nt", reason="AppContainer and link semantics are Windows-only")


def invocation(**args) -> ToolInvocation:
    return ToolInvocation(attempt_id="att-1", tool_id="run_tests", args_digest="digest", args=dict(args))


def mklink(kind: str, link: Path, target: Path) -> None:
    completed = subprocess.run(["cmd", "/c", "mklink", kind, str(link), str(target)],
                               capture_output=True, text=True, encoding="utf-8", errors="replace")
    if completed.returncode != 0 or not os.path.lexists(link):
        pytest.skip("this host cannot create the link the control needs")


# ======================================================================================
# Configuration — default OFF, and an enabled config must be complete
# ======================================================================================


def test_isolation_is_off_when_the_host_says_nothing() -> None:
    assert iso.IsolationConfig.from_host({}).enabled is False
    assert iso.IsolationConfig.from_host({"process_isolation": None}).enabled is False
    assert iso.IsolationConfig.from_host({"process_isolation": {"enabled": False}}).enabled is False


def test_enabled_without_a_runtime_root_is_refused() -> None:
    with pytest.raises(iso.IsolationUnavailable) as refused:
        iso.IsolationConfig.from_host({"process_isolation": {"enabled": True}})
    assert refused.value.code == "ISOLATION_RUNTIME_REQUIRED"


def test_enabled_without_a_staging_parent_is_refused(tmp_path: Path) -> None:
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    (runtime / "python.exe").write_bytes(b"")
    with pytest.raises(iso.IsolationUnavailable) as refused:
        iso.IsolationConfig.from_host({"process_isolation": {"enabled": True, "runtime_root": str(runtime)}})
    assert refused.value.code == "ISOLATION_STAGING_REQUIRED"


def test_a_non_boolean_enabled_is_refused() -> None:
    with pytest.raises(iso.IsolationUnavailable) as refused:
        iso.IsolationConfig.from_host({"process_isolation": {"enabled": "yes"}})
    assert refused.value.code == "ISOLATION_CONFIG_INVALID"


# ======================================================================================
# Scan / materialize / verify — the window-D controls, in product code
# ======================================================================================


def tree(tmp_path: Path) -> Path:
    root = tmp_path / "workspace"
    (root / "src").mkdir(parents=True)
    (root / "tests").mkdir()
    (root / "src" / "app.py").write_text("value = 1\n", encoding="utf-8")
    (root / "tests" / "test_app.py").write_text("def test_app():\n    assert True\n", encoding="utf-8")
    return root


def test_a_junction_is_refused_before_materialization(tmp_path: Path) -> None:
    root = tree(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("secret\n", encoding="utf-8")
    mklink("/J", root / "src" / "link", outside)
    scanned = iso.scan(root)
    assert not scanned.ok
    assert any(item["code"] == "REPARSE_POINT_REFUSED" for item in scanned.refusals)
    with pytest.raises(iso.StageRefused) as refused:
        iso.materialize(scanned, tmp_path / "staging")
    assert refused.value.code == "SCAN_REFUSED"
    assert not (tmp_path / "staging").exists()


def test_a_multi_link_file_is_refused(tmp_path: Path) -> None:
    root = tree(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("secret\n", encoding="utf-8")
    mklink("/H", root / "src" / "linked.txt", outside)
    scanned = iso.scan(root)
    assert any(item["code"] == "MULTI_LINK_REFUSED" for item in scanned.refusals)


def test_an_acl_denied_entry_is_not_eligible_for_isolation(tmp_path: Path) -> None:
    import csv

    root = tree(tmp_path)
    relative = "src/denied.txt"
    victim = root / relative
    victim.write_text("x\n", encoding="utf-8")
    account = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"],
                             capture_output=True, text=True, encoding="utf-8", errors="replace", check=True)
    _, sid = next(csv.reader(account.stdout.strip().splitlines()))
    trustee = f"*{sid}"
    try:
        denied = subprocess.run(["icacls", str(victim), "/deny", f"{trustee}:(RD)"],
                                capture_output=True)
        assert denied.returncode == 0
        with pytest.raises(PermissionError):
            victim.read_bytes()

        scanned = iso.scan(root)
        assert relative not in scanned.entries
        assert any(item["relative"] == relative
                   and item["code"] in {"ENTRY_IDENTITY_UNAVAILABLE", "ENTRY_UNREADABLE"}
                   for item in scanned.refusals), scanned.refusals
    finally:
        restored = subprocess.run(["icacls", str(victim), "/remove:d", trustee],
                                  capture_output=True)
        assert restored.returncode == 0


def test_materialize_refuses_a_source_swapped_for_a_hardlink_after_the_scan(tmp_path: Path) -> None:
    """Window-D review F1: without the re-check, the OUTSIDE bytes are copied into staging."""
    root = tree(tmp_path)
    scanned = iso.scan(root)
    outside = tmp_path / "outside.txt"
    outside.write_text("OUTSIDE-CONTENT\n", encoding="utf-8")
    victim = root / "tests" / "test_app.py"
    victim.unlink()
    mklink("/H", victim, outside)
    staging = tmp_path / "staging"
    with pytest.raises(iso.StageRefused) as refused:
        iso.materialize(scanned, staging)
    assert refused.value.code in ("SOURCE_CHANGED_SINCE_SCAN", "SOURCE_LINK_COUNT_CHANGED")
    assert not (staging / "tests" / "test_app.py").exists() or \
        "OUTSIDE-CONTENT" not in (staging / "tests" / "test_app.py").read_text(encoding="utf-8")


def test_verify_detects_replacement_and_a_late_junction(tmp_path: Path) -> None:
    root = tree(tmp_path)
    scanned = iso.scan(root)
    victim = root / "src" / "app.py"
    victim.write_text("value = 2\n", encoding="utf-8")
    assert any(change["relative"] == "src/app.py" and change["change"] == "CONTENT_CHANGED"
               for change in iso.verify_unchanged(scanned))
    victim.write_text("value = 1\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    mklink("/J", root / "src" / "late-link", outside)
    assert any(change["relative"] == "src/late-link" and change["change"] == "APPEARED_AFTER_SCAN"
               for change in iso.verify_unchanged(scanned))


def test_materialized_files_are_new_single_link_identities(tmp_path: Path) -> None:
    root = tree(tmp_path)
    scanned = iso.scan(root)
    staging = tmp_path / "staging"
    report = iso.materialize(scanned, staging)
    assert {item["relative"] for item in report["files"]} == {"src/app.py", "tests/test_app.py"}
    for item in report["files"]:
        assert item["links"] == 1
        assert item["file_index"] != scanned.entries[item["relative"]].file_index


# ======================================================================================
# Adapter wiring — default OFF is the old path; a failed boundary never falls back
# ======================================================================================


def test_the_default_adapter_still_runs_on_the_host(tmp_path: Path) -> None:
    adapter = RunTestsAdapter(workspace_root=tmp_path)
    outcome = adapter.invoke(invocation(commands=[[sys.executable, "-c", "print('host-path')"]]))
    assert outcome.failed is False
    assert "host-path" in outcome.payload
    assert "isolated" not in outcome.effect_receipt


def test_autonomous_native_command_never_falls_back_without_a_demand(tmp_path, monkeypatch):
    from zonghe_runtime.runtime import native_commands

    def forbidden_tree():
        pytest.fail("an autonomous check reached the host subprocess path")

    monkeypatch.setattr(native_commands, "_OwnedProcessTree", forbidden_tree)
    adapter = native_commands.NativeCommandAdapter(
        workspace_root=tmp_path,
        config=native_commands.NativeCommandConfig(executables=(("pytest", sys.executable),)),
    )
    adapter.isolated_only = True
    result = adapter.invoke(invocation(commands=[["pytest", "tests"]]))
    assert result.failed
    assert result.payload == "AUTONOMY_ISOLATION_PLAN_REQUIRED"
    assert adapter.last_capture is None


def test_autonomous_staging_only_reads_pinned_inputs(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_demo.py").write_bytes(b"pass\n")
    (tmp_path / ".env").write_bytes(b"synthetic private fixture")
    expected = {"tests/test_demo.py": iso._file_sha256(tmp_path / "tests/test_demo.py")}
    scan = iso._scan_admitted_inputs(tmp_path, expected, "tests")
    assert scan.ok and set(scan.entries) == {"tests", "tests/test_demo.py"}

    (tmp_path / "tests" / "test_demo.py").write_bytes(b"changed")
    with pytest.raises(iso.StageRefused, match="STAGING_INPUT_CHANGED"):
        iso._scan_admitted_inputs(tmp_path, expected, "tests")

    expected[".env"] = iso._file_sha256(tmp_path / ".env")
    with pytest.raises(iso.StageRefused, match="STAGING_INPUT_REFUSED"):
        iso._scan_admitted_inputs(tmp_path, expected, ".")


def test_core_permit_limits_autonomous_os_dispatch_deadline():
    from datetime import datetime, timedelta, timezone
    import time

    now = datetime.now(timezone.utc)
    granted_until = (now + timedelta(seconds=2)).isoformat().replace("+00:00", "Z")
    guessed_deadline = time.monotonic() + 30
    assert iso._core_launch_deadline({"expires_at": granted_until}, guessed_deadline) < guessed_deadline - 25
    expired = (now - timedelta(seconds=1)).isoformat().replace("+00:00", "Z")
    with pytest.raises(iso.IsolationUnavailable, match="ISOLATION_DEADLINE_EXCEEDED"):
        iso._core_launch_deadline({"expires_at": expired}, guessed_deadline)


def test_a_failed_boundary_is_a_refusal_not_a_host_fallback(tmp_path: Path, monkeypatch) -> None:
    class Unavailable:
        def run(self, *args, **kwargs):
            raise iso.IsolationUnavailable("ISOLATION_PROFILE_UNAVAILABLE", "probe")

    def forbid_host_run(*args, **kwargs):  # pragma: no cover - the assertion is that it is not called
        raise AssertionError("the host subprocess path was used after the boundary failed")

    monkeypatch.setattr("zonghe_runtime.runtime.tool_adapters.subprocess.run", forbid_host_run)
    adapter = RunTestsAdapter(workspace_root=tmp_path, isolation=Unavailable())
    outcome = adapter.invoke(invocation(commands=[["python", "-c", "print(1)"]]))
    assert outcome.failed is True
    assert outcome.effect_receipt == ""
    assert "ISOLATION_PROFILE_UNAVAILABLE" in outcome.payload


def test_the_adapter_declares_isolation_in_its_receipt(tmp_path: Path, monkeypatch) -> None:
    class Runs:
        def run(self, workspace, commands, cwd, timeout, cancel=None, max_output_bytes=65536):
            return iso.IsolatedRun(
                exit_code=0, stdout=b"1 passed\n", stderr=b"", timed_out=False, cancelled=False,
                staging=None, changes=[], process_id=4242, staged_cwd=str(tmp_path),
                reclaimed=True, survivors=0, output_truncated=False,
                receipt={"commands": [{"argv": ["python", "-I", "x.py"], "exit": 0, "timed_out": False}]},
            )

    adapter = RunTestsAdapter(workspace_root=tmp_path, isolation=Runs())
    outcome = adapter.invoke(invocation(commands=[["python", "x.py"]]))
    assert outcome.failed is False
    assert outcome.effect_receipt.startswith("run_tests:isolated:")
    assert "1 passed" in outcome.payload


def test_the_workspace_registry_hands_the_boundary_to_run_tests(tmp_path: Path) -> None:
    from zonghe_runtime.runtime.workspace_tool_family import workspace_adapters

    marker = object()
    adapters = workspace_adapters(tmp_path, isolation=marker)
    assert adapters["run_tests"].isolation is marker
    assert adapters["run_command"].__class__.__name__ == "RunCommandAdapter"


# ======================================================================================
# Integration — a real AppContainer run, only where a runtime copy is supplied
# ======================================================================================

RUNTIME = os.environ.get("ZONGHE_G03_RUNTIME")


@pytest.mark.skipif(not RUNTIME or not Path(RUNTIME, "python.exe").is_file(),
                    reason="set ZONGHE_G03_RUNTIME to a dedicated interpreter copy")
def test_the_container_runs_pytest_and_refuses_the_outside_read(tmp_path: Path) -> None:
    workspace = tree(tmp_path)
    staging_parent = tmp_path / "staging-parent"
    staging_parent.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("outside\n", encoding="utf-8")
    (workspace / "tests" / "test_escape.py").write_text(
        "import pathlib, pytest\n"
        "def test_cannot_read_outside():\n"
        f"    with pytest.raises(PermissionError):\n        pathlib.Path({str(outside)!r}).read_text()\n"
        "def test_cannot_write_source():\n"
        "    with pytest.raises(PermissionError):\n        pathlib.Path('src/probe.txt').write_text('x')\n",
        encoding="utf-8")
    config = iso.IsolationConfig.from_host({"process_isolation": {
        "enabled": True, "runtime_root": RUNTIME, "staging_parent": str(staging_parent), "timeout_s": 180}})
    adapter = RunTestsAdapter(workspace_root=workspace, isolation=iso.ProcessIsolation(config))
    outcome = adapter.invoke(invocation(commands=[["pytest", "-q", "-p", "no:cacheprovider", "tests"]]))
    assert outcome.failed is False, outcome.payload
    assert outcome.effect_receipt.startswith("run_tests:isolated:")
    assert "passed" in outcome.payload
    assert not (workspace / "src" / "probe.txt").exists()
    assert sorted(p.name for p in staging_parent.iterdir()) == []  # staging removed


# ======================================================================================
# Step 1 repairs — the start gate, cancel, the output cap, and measured facts
# ======================================================================================


def _config(tmp_path: Path, runtime: str) -> iso.IsolationConfig:
    staging = tmp_path / "staging-parent"
    staging.mkdir()
    return iso.IsolationConfig.from_host({"process_isolation": {
        "enabled": True, "runtime_root": runtime, "staging_parent": str(staging), "timeout_s": 60}})


def test_a_non_empty_change_list_creates_no_process(tmp_path: Path) -> None:
    """Contract-review F5: the start gate is a gate, not a report.

    The staging tree is swapped for a junction after the scan; the runner must refuse and leave
    the staging parent empty (the staging root is removed), with no AppContainer profile left.
    """
    workspace = tree(tmp_path)
    staging_parent = tmp_path / "staging-parent"
    staging_parent.mkdir()
    config = iso.IsolationConfig(enabled=True, runtime_root=tmp_path / "unused-runtime",
                                 staging_parent=staging_parent, timeout_s=60)
    runner = iso.ProcessIsolation(config)
    outside = tmp_path / "outside"
    outside.mkdir()
    original_launch = iso.ProcessIsolation._launch

    def refuse_launch(*args, **kwargs):  # pragma: no cover - the assertion is that it is not called
        raise AssertionError("a process was created for a staging tree that changed")

    real_scan = iso.scan
    calls = {"n": 0}

    def scan_then_swap(root):
        result = real_scan(root)
        calls["n"] += 1
        if calls["n"] == 1:  # after the pre-start scan, swap one staged file for a junction
            victim = Path(root) / "src" / "app.py"
            victim.unlink()
            subprocess.run(["cmd", "/c", "mklink", "/J", str(victim), str(outside)], capture_output=True)
        return result

    import unittest.mock as mock
    with mock.patch.object(iso, "scan", side_effect=scan_then_swap), \
         mock.patch.object(iso.ProcessIsolation, "_launch", refuse_launch):
        with pytest.raises(iso.StageRefused) as refused:
            runner.run(workspace, [["python", "-c", "print(1)"]], ".", 30)
    assert refused.value.code in ("STAGING_CHANGED_BEFORE_START", "STAGING_LINKS_REFUSED",
                                  "SOURCE_BECAME_REPARSE_POINT", "SOURCE_CHANGED_SINCE_SCAN")
    assert sorted(p.name for p in staging_parent.iterdir()) == []


@pytest.mark.skipif(not RUNTIME or not Path(RUNTIME, "python.exe").is_file(),
                    reason="set ZONGHE_G03_RUNTIME to a dedicated interpreter copy")
def test_a_cancelled_run_terminates_the_job_and_reports_unknown(tmp_path: Path) -> None:
    import threading
    from zonghe_runtime.runtime.native_commands import NativeCommandAdapter, NativeCommandConfig

    workspace = tree(tmp_path)
    staging_parent = tmp_path / "staging-parent"
    staging_parent.mkdir()
    config = iso.IsolationConfig.from_host({"process_isolation": {
        "enabled": True, "runtime_root": RUNTIME,
        "staging_parent": str(staging_parent), "timeout_s": 60}})
    adapter = NativeCommandAdapter(
        workspace_root=workspace,
        config=NativeCommandConfig(executables=(("python", sys.executable),), max_timeout_s=60),
    )
    adapter.isolation = iso.ProcessIsolation(config)
    threading.Timer(1.0, adapter.cancel).start()
    outcome = adapter.invoke(invocation(commands=[["python", "-c", "import time; time.sleep(30)"]]))
    assert outcome.outcome_unknown is True
    assert adapter.last_capture.reason == "CANCELLED"
    assert adapter.last_capture.reclaimed is True


@pytest.mark.skipif(not RUNTIME or not Path(RUNTIME, "python.exe").is_file(),
                    reason="set ZONGHE_G03_RUNTIME to a dedicated interpreter copy")
def test_an_output_cap_is_reported_not_hidden(tmp_path: Path) -> None:
    from zonghe_runtime.runtime.native_commands import NativeCommandAdapter, NativeCommandConfig

    workspace = tree(tmp_path)
    staging_parent = tmp_path / "staging-parent"
    staging_parent.mkdir()
    config = iso.IsolationConfig.from_host({"process_isolation": {
        "enabled": True, "runtime_root": RUNTIME,
        "staging_parent": str(staging_parent), "timeout_s": 60}})
    adapter = NativeCommandAdapter(
        workspace_root=workspace,
        config=NativeCommandConfig(executables=(("python", sys.executable),), max_output_bytes=64,
                                   max_timeout_s=60),
    )
    adapter.isolation = iso.ProcessIsolation(config)
    outcome = adapter.invoke(invocation(commands=[[
        "python", "-c", "print('x' * 2000)"]]))
    assert outcome.outcome_unknown is True
    assert adapter.last_capture.reason == "OUTPUT_LIMIT"


@pytest.mark.skipif(not RUNTIME or not Path(RUNTIME, "python.exe").is_file(),
                    reason="set ZONGHE_G03_RUNTIME to a dedicated interpreter copy")
def test_the_capture_records_the_real_pid_and_the_staged_cwd(tmp_path: Path) -> None:
    from zonghe_runtime.runtime.native_commands import NativeCommandAdapter, NativeCommandConfig

    workspace = tree(tmp_path)
    staging_parent = tmp_path / "staging-parent"
    staging_parent.mkdir()
    config = iso.IsolationConfig.from_host({"process_isolation": {
        "enabled": True, "runtime_root": RUNTIME, "staging_parent": str(staging_parent), "timeout_s": 60}})
    adapter = NativeCommandAdapter(
        workspace_root=workspace,
        config=NativeCommandConfig(executables=(("python", sys.executable),), max_timeout_s=60),
    )
    adapter.isolation = iso.ProcessIsolation(config)
    outcome = adapter.invoke(invocation(commands=[["python", "-c", "print('inside')"]]))
    capture = adapter.last_capture
    assert outcome.failed is False
    assert capture.process_id > 0
    assert capture.reclaimed is True
    assert os.path.normcase(capture.execution_cwd) != os.path.normcase(str(workspace))
    assert "staging" in capture.execution_cwd


# ======================================================================================
# Step 2 — the hold closes the swap window, and bytecode lands in the authorized directory
# ======================================================================================


def test_the_hold_blocks_a_rename_of_the_staging_root(tmp_path: Path) -> None:
    """The measured property the closure rests on: no DELETE sharing ⇒ no rename."""
    root = tmp_path / "staging"
    root.mkdir()
    scanned = iso.scan(tmp_path)  # root itself is the entry under test
    holds = iso._hold_directories(root, iso.scan(root))
    try:
        with pytest.raises(OSError) as refused:
            os.rename(root, tmp_path / "moved")
        assert getattr(refused.value, "winerror", None) == 32
    finally:
        for handle in holds:
            iso._kernel.CloseHandle(handle)
    os.rename(root, tmp_path / "moved")  # and it works again once released
    assert (tmp_path / "moved").is_dir()


@pytest.mark.skipif(not RUNTIME or not Path(RUNTIME, "python.exe").is_file(),
                    reason="set ZONGHE_G03_RUNTIME to a dedicated interpreter copy")
def test_the_hold_still_lets_the_container_write(tmp_path: Path) -> None:
    """A hold must not turn the run into a read-only failure: creation inside still works."""
    workspace = tree(tmp_path)
    staging_parent = tmp_path / "staging-parent"
    staging_parent.mkdir()
    config = iso.IsolationConfig.from_host({"process_isolation": {
        "enabled": True, "runtime_root": RUNTIME, "staging_parent": str(staging_parent), "timeout_s": 60}})
    runner = iso.ProcessIsolation(config)
    run = runner.run(workspace, [["python", "-c",
        "import pathlib; pathlib.Path('results/probe.txt').write_text('x'); print('wrote')"]], ".", 60)
    assert run.exit_code == 0, run.stdout + run.stderr
    assert run.reclaimed is True and run.survivors == 0


@pytest.mark.skipif(not RUNTIME or not Path(RUNTIME, "python.exe").is_file(),
                    reason="set ZONGHE_G03_RUNTIME to a dedicated interpreter copy")
def test_bytecode_is_disabled_in_the_real_isolated_child(tmp_path: Path) -> None:
    workspace = tree(tmp_path)
    runner = iso.ProcessIsolation(_config(tmp_path, RUNTIME))
    run = runner.run(workspace, [["python", "-c",
        "import json, pathlib, sys; sys.path.insert(0, str(pathlib.Path.cwd())); import src.app; "
        "print(json.dumps({'isolated': sys.flags.isolated, 'no_bytecode': sys.dont_write_bytecode, "
        "'src_cache': list(str(p) for p in pathlib.Path('src').rglob('*.pyc'))}))"]], ".", 60)
    assert run.exit_code == 0, run.stdout + run.stderr
    facts = json.loads(run.stdout)
    assert facts == {"isolated": 1, "no_bytecode": True, "src_cache": []}


def test_the_environment_block_carries_no_host_secrets() -> None:
    """The block is an allow-list. API keys and tokens must not be copied into the container."""
    block = bytes(iso._environment_block(Path("C:/x"))).decode("utf-16-le", "replace")
    names = {line.split("=", 1)[0].upper() for line in block.split("\x00") if "=" in line}
    forbidden = {name for name in names if "KEY" in name or "TOKEN" in name or "PASSWORD" in name
                 or name in {"PYTHONPATH", "PYTHONHOME", "PIP_INDEX_URL"}}
    assert forbidden == set(), forbidden


# Launch hardening: each case exercises a missing boundary, rather than source-text assertions.

@pytest.mark.skipif(not RUNTIME or not Path(RUNTIME, "python.exe").is_file(),
                    reason="set ZONGHE_G03_RUNTIME to a dedicated interpreter copy")
def test_an_inheritable_host_sentinel_is_unusable_by_the_child(tmp_path: Path) -> None:
    import msvcrt
    sentinel = tmp_path / "host-sentinel.txt"
    sentinel.write_bytes(b"synthetic-host-handle")
    fd = os.open(sentinel, os.O_RDONLY)
    try:
        os.set_inheritable(fd, True)
        handle = msvcrt.get_osfhandle(fd)
        workspace = tree(tmp_path)
        runner = iso.ProcessIsolation(_config(tmp_path, RUNTIME))
        code = (
            "import ctypes, ctypes.wintypes as w, json, sys; "
            "k=ctypes.WinDLL('kernel32', use_last_error=True); "
            "k.ReadFile.argtypes=[w.HANDLE,w.LPVOID,w.DWORD,ctypes.POINTER(w.DWORD),w.LPVOID]; "
            "b=ctypes.create_string_buffer(64); n=w.DWORD(); "
            f"\ntry: ok=k.ReadFile(w.HANDLE({handle}),b,64,ctypes.byref(n),None)\nexcept OSError: ok=0\n"
            "print(json.dumps({'read': bool(ok), 'payload': b.raw[:n.value].decode(), 'stdin_eof': sys.stdin.buffer.read() == b''})); "
            "print('stderr-works', file=sys.stderr)"
        )
        run = runner.run(workspace, [["python", "-c", code]], ".", 60)
        assert run.exit_code == 0, run.stdout + run.stderr
        assert json.loads(run.stdout) == {"read": False, "payload": "", "stdin_eof": True}
        assert b"stderr-works" in run.stderr
    finally:
        os.close(fd)


def _nested_child_temp_facts(tmp_path: Path) -> dict:
    workspace = tree(tmp_path)
    runner = iso.ProcessIsolation(_config(tmp_path, RUNTIME))
    code = (
        "import json, os, pathlib, sys, tempfile; "
        "sys.path.insert(0, str(pathlib.Path.cwd().parent)); import src.app; "
        "fd, name=tempfile.mkstemp(); os.close(fd); "
        "marker=pathlib.Path(os.environ['TEMP'])/'g03-synthetic-cleanup-marker.txt'; "
        "marker.write_text('synthetic-only'); "
        "print(json.dumps({'cwd': str(pathlib.Path.cwd()), 'temp': tempfile.gettempdir(), "
        "'file': name, 'marker': str(marker), 'TEMP': os.environ['TEMP'], 'TMP': os.environ['TMP'], "
        "'TMPDIR': os.environ['TMPDIR'], 'cache': os.environ['PYTHONPYCACHEPREFIX'], "
        "'no_bytecode': sys.dont_write_bytecode, "
        "'src_cache': [str(p) for p in pathlib.Path.cwd().rglob('*.pyc')]}))"
    )
    run = runner.run(workspace, [["python", "-c", code]], "src", 60)
    assert run.exit_code == 0, run.stdout + run.stderr
    facts = json.loads(run.stdout)
    print("NESTED_CHILD_FACTS", json.dumps(facts, sort_keys=True))
    return facts


@pytest.mark.skipif(not RUNTIME or not Path(RUNTIME, "python.exe").is_file(),
                    reason="set ZONGHE_G03_RUNTIME to a dedicated interpreter copy")
def test_nested_cwd_uses_authorized_temp_and_no_bytecode_cache(tmp_path: Path) -> None:
    facts = _nested_child_temp_facts(tmp_path)
    results = Path(facts["cwd"]).parent / "results"
    assert Path(facts["temp"]) == Path(facts["TMPDIR"]) == results / "temp"
    assert Path(facts["file"]).parent == results / "temp"
    assert Path(facts["cache"]) == results / "pycache"
    assert facts["no_bytecode"] is True and facts["src_cache"] == []


@pytest.mark.skipif(not RUNTIME or not Path(RUNTIME, "python.exe").is_file(),
                    reason="set ZONGHE_G03_RUNTIME to a dedicated interpreter copy")
def test_os_profile_temp_is_per_run_and_the_synthetic_marker_is_removed(tmp_path: Path) -> None:
    # TASK-BRIEF recorded correction: TEMP/TMP are OS-owned profile paths, not staging/results.
    facts = _nested_child_temp_facts(tmp_path)
    os_temp = Path(facts["TEMP"])
    assert os_temp == Path(facts["TMP"])
    assert os_temp.parts[-2:] == ("AC", "Temp")
    assert os_temp.parent.parent.name.startswith("zonghe-g03-")
    marker = Path(facts["marker"])
    assert marker.parent == os_temp and marker.name == "g03-synthetic-cleanup-marker.txt"
    print("PROFILE_MARKER_AFTER_RUN", json.dumps({"path": str(marker), "exists": marker.exists()}))
    assert not marker.exists(), "OS profile cleanup did not remove the synthetic marker"


def test_input_holds_block_write_and_replace_but_release_after_close(tmp_path: Path) -> None:
    root = tree(tmp_path)
    holds = iso._hold_directories(root, iso.scan(root))
    victim = root / "src" / "app.py"
    replacement = tmp_path / "replacement.py"
    replacement.write_text("value=9", encoding="utf-8")
    try:
        with pytest.raises(OSError):
            victim.write_text("value=2", encoding="utf-8")
        with pytest.raises(OSError):
            os.replace(replacement, victim)
    finally:
        for handle in holds:
            iso._kernel.CloseHandle(handle)
    victim.write_text("value=3", encoding="utf-8")
    os.replace(replacement, victim)
    assert victim.read_text(encoding="utf-8") == "value=9"


def test_invalid_partial_hold_refuses_launch_and_releases_previous_handles(tmp_path: Path, monkeypatch) -> None:
    workspace = tree(tmp_path)
    staging_parent = tmp_path / "staging-parent"
    staging_parent.mkdir()
    runner = iso.ProcessIsolation(iso.IsolationConfig(
        enabled=True, runtime_root=tmp_path / "unused-runtime", staging_parent=staging_parent))
    real_create = iso._kernel.CreateFileW
    roots = []
    def fail_input(path, *args):
        if str(staging_parent) in str(path) and int(args[1]) != iso._FILE_SHARE_ALL:
            if Path(path).name == "app.py":
                return iso._INVALID_HANDLE_VALUE
            if Path(path).parent == staging_parent:
                roots.append(Path(path))
        return real_create(path, *args)
    monkeypatch.setattr(iso._kernel, "CreateFileW", fail_input)
    monkeypatch.setattr(iso, "_ensure_profile", lambda prefix: (None, "synthetic-sid", ""))
    monkeypatch.setattr(iso, "_icacls", lambda *args: 0)
    def no_launch(*args):
        pytest.fail("partial hold failure reached launch")
    monkeypatch.setattr(runner, "_launch", no_launch)
    with pytest.raises(iso.IsolationUnavailable):
        runner.run(workspace, [["python", "-c", "print(1)"]], ".", 30)
    assert roots
    assert list(staging_parent.iterdir()) == []
    # The old root could not have been removed if any earlier directory hold leaked.


def test_changed_input_during_hold_acquisition_never_executes(tmp_path: Path, monkeypatch) -> None:
    workspace = tree(tmp_path)
    staging_parent = tmp_path / "staging-parent"
    staging_parent.mkdir()
    runner = iso.ProcessIsolation(iso.IsolationConfig(
        enabled=True, runtime_root=tmp_path / "unused-runtime", staging_parent=staging_parent))
    real_hold = iso._hold_directories
    def change_before_hold(root, scanned):
        (root / "src" / "app.py").write_text("value = 9\n", encoding="utf-8")
        return real_hold(root, scanned)
    monkeypatch.setattr(iso, "_hold_directories", change_before_hold)
    monkeypatch.setattr(iso, "_ensure_profile", lambda prefix: (None, "synthetic-sid", ""))
    monkeypatch.setattr(iso, "_icacls", lambda *args: 0)
    def no_launch(*args):
        pytest.fail("changed input reached launch")
    monkeypatch.setattr(runner, "_launch", no_launch)
    with pytest.raises((iso.StageRefused, iso.IsolationUnavailable)):
        runner.run(workspace, [["python", "-c", "print(1)"]], ".", 30)
    assert list(staging_parent.iterdir()) == []


@pytest.mark.skipif(not RUNTIME or not Path(RUNTIME, "python.exe").is_file(),
                    reason="set ZONGHE_G03_RUNTIME to a dedicated interpreter copy")
def test_multiple_commands_can_create_and_update_results(tmp_path: Path) -> None:
    workspace = tree(tmp_path)
    runner = iso.ProcessIsolation(_config(tmp_path, RUNTIME))
    run = runner.run(workspace, [
        ["python", "-c", "import pathlib; pathlib.Path('results/new.txt').write_text('one')"],
        ["python", "-c", "import pathlib; p=pathlib.Path('results/new.txt'); p.write_text(p.read_text()+'two'); print(p.read_text())"],
    ], ".", 60)
    assert run.exit_code == 0, run.stdout + run.stderr
    assert b"onetwo" in run.stdout and run.reclaimed is True


@pytest.mark.parametrize("failure", ["open-stderr", "open-stdin", "inherit", "attribute"])
def test_launch_preparation_failure_closes_all_open_descriptors(tmp_path: Path, monkeypatch, failure: str) -> None:
    runner = iso.ProcessIsolation(iso.IsolationConfig(enabled=True, runtime_root=tmp_path))
    opened = []
    real_open = os.open
    def open_capture(path, *args, **kwargs):
        if (failure == "open-stderr" and len(opened) == 1) or (failure == "open-stdin" and len(opened) == 2):
            raise OSError("synthetic open failure")
        fd = real_open(path, *args, **kwargs)
        opened.append(fd)
        return fd
    monkeypatch.setattr(iso.os, "open", open_capture)
    if failure == "inherit":
        monkeypatch.setattr(iso._kernel, "SetHandleInformation", lambda *args: 0)
    if failure == "attribute":
        real_update = iso._kernel.UpdateProcThreadAttribute
        def fail_handle_list(attributes, flags, key, *args):
            if key == 0x00020002:
                return 0
            return real_update(attributes, flags, key, *args)
        monkeypatch.setattr(iso._kernel, "UpdateProcThreadAttribute", fail_handle_list)
    create_attempts = []
    def no_create(*args):
        create_attempts.append(True)
        return 0
    monkeypatch.setattr(iso._kernel, "CreateProcessW", no_create)
    with pytest.raises((iso.IsolationUnavailable, OSError)):
        runner._launch(None, ["python", "-c", "print(1)"], tmp_path,
                       tmp_path / "out.txt", tmp_path / "err.txt")
    assert opened
    assert create_attempts == [], "preparation failure must refuse before CreateProcessW"
    for fd in opened:
        with pytest.raises(OSError):
            os.fstat(fd)


@pytest.mark.skipif(not RUNTIME or not Path(RUNTIME, "python.exe").is_file(),
                    reason="set ZONGHE_G03_RUNTIME to a dedicated interpreter copy")
def test_wait_exception_keeps_input_pinned_until_job_close(tmp_path: Path, monkeypatch) -> None:
    workspace = tree(tmp_path)
    runner = iso.ProcessIsolation(_config(tmp_path, RUNTIME))
    real_close = runner._close
    held_at_reclamation = []
    def close_job(pi, job):
        staged = next(runner.config.staging_parent.iterdir())
        try:
            (staged / "src" / "app.py").write_text("value=9", encoding="utf-8")
        except OSError:
            held_at_reclamation.append(True)
        else:
            held_at_reclamation.append(False)
        return real_close(pi, job)
    def fail_wait(*args):
        raise RuntimeError("synthetic wait failure")
    monkeypatch.setattr(runner, "_close", close_job)
    monkeypatch.setattr(runner, "_wait", fail_wait)
    run = runner.run(workspace, [["python", "-c", "import time; time.sleep(30)"]], ".", 60)
    assert run.execution_error == "ISOLATION_WAIT_FAILED"
    assert run.process_id > 0 and run.reclaimed is True and run.survivors == 0
    assert run.timed_out is False and run.cancelled is False and run.output_truncated is False
    assert held_at_reclamation == [True]
    assert list(runner.config.staging_parent.iterdir()) == []


def test_close_waits_for_job_descendants_before_reporting_reclaimed(tmp_path: Path, monkeypatch) -> None:
    from types import SimpleNamespace
    runner = iso.ProcessIsolation(iso.IsolationConfig(enabled=True, runtime_root=tmp_path))
    remaining = iter([1, 0])
    monkeypatch.setattr(runner, "_survivors", lambda job: next(remaining))
    monkeypatch.setattr(iso._kernel, "TerminateJobObject", lambda *args: 1)
    monkeypatch.setattr(iso._kernel, "WaitForSingleObject", lambda *args: 0)
    monkeypatch.setattr(iso._kernel, "CloseHandle", lambda *args: 1)
    assert runner._close(SimpleNamespace(hProcess=1, hThread=2), 3) == 0


def test_hold_refuses_a_replaced_identity_and_a_reparse_root(tmp_path: Path) -> None:
    root = tree(tmp_path)
    scanned = iso.scan(root)
    victim = root / "src" / "app.py"
    replacement = tmp_path / "replacement.py"
    replacement.write_text("value = 1\n", encoding="utf-8")
    os.replace(replacement, victim)
    with pytest.raises(iso.IsolationUnavailable):
        handles = iso._hold_directories(root, scanned)
        for handle in handles:
            iso._kernel.CloseHandle(handle)
    os.rename(root, tmp_path / "moved")
    mklink("/J", root, tmp_path / "moved")
    with pytest.raises(iso.IsolationUnavailable):
        handles = iso._hold_directories(root, scanned)
        for handle in handles:
            iso._kernel.CloseHandle(handle)


@pytest.mark.skipif(not RUNTIME or not Path(RUNTIME, "python.exe").is_file(),
                    reason="set ZONGHE_G03_RUNTIME to a dedicated interpreter copy")
@pytest.mark.parametrize("failure", ["wait", "readback"])
def test_post_resume_errors_are_unknown_with_real_process_facts(tmp_path: Path, monkeypatch, failure: str) -> None:
    from zonghe_runtime.runtime.native_commands import NativeCommandAdapter, NativeCommandConfig
    workspace = tree(tmp_path)
    runner = iso.ProcessIsolation(_config(tmp_path, RUNTIME))
    adapter = NativeCommandAdapter(workspace_root=workspace,
        config=NativeCommandConfig(executables=(("python", sys.executable),), max_timeout_s=60))
    adapter.isolation = runner
    resumed = []
    real_resume = runner._resume
    def resume(pi):
        real_resume(pi)
        resumed.append(int(pi.dwProcessId))
    monkeypatch.setattr(runner, "_resume", resume)
    def fail(*args):
        raise OSError("synthetic-private-path-and-token-do-not-persist")
    if failure == "wait":
        monkeypatch.setattr(runner, "_wait", fail)
    else:
        monkeypatch.setattr(iso, "_read_capture", fail)
    outcome = adapter.invoke(invocation(commands=[["python", "-c", "print('started')"]]))
    assert resumed
    assert outcome.outcome_unknown is True, outcome.payload
    assert outcome.failed is False and outcome.capture_complete is False
    assert "PROCESS_ISOLATION_REFUSED" not in outcome.payload
    assert "synthetic-private" not in outcome.payload
    capture = adapter.last_capture
    assert capture is not None
    assert capture.status == "OUTCOME_UNKNOWN" and capture.exit_code is None
    assert capture.reason == ("ISOLATION_WAIT_FAILED" if failure == "wait" else "ISOLATION_CAPTURE_FAILED")
    assert capture.process_id == resumed[0] and capture.process_id > 0
    assert Path(capture.execution_cwd).parent == runner.config.staging_parent
    assert capture.reclaimed is True and capture.capture_complete is False
    assert capture.stdout_complete is False and capture.stderr_complete is False
    payload = json.loads(outcome.payload)
    assert payload["survivors"] == 0
    command = payload["commands"][0]
    assert command["timed_out"] is False and command["cancelled"] is False
    assert command["process_id"] == resumed[0]
    assert list(runner.config.staging_parent.iterdir()) == []


@pytest.mark.skipif(not RUNTIME or not Path(RUNTIME, "python.exe").is_file(),
                    reason="set ZONGHE_G03_RUNTIME to a dedicated interpreter copy")
@pytest.mark.parametrize("survivors", [-1, 1])
def test_unproved_survivors_stay_unknown_and_are_not_replaced_with_zero(tmp_path: Path, monkeypatch, survivors: int) -> None:
    from zonghe_runtime.runtime.native_commands import NativeCommandAdapter, NativeCommandConfig
    workspace = tree(tmp_path)
    runner = iso.ProcessIsolation(_config(tmp_path, RUNTIME))
    adapter = NativeCommandAdapter(workspace_root=workspace,
        config=NativeCommandConfig(executables=(("python", sys.executable),), max_timeout_s=60))
    adapter.isolation = runner
    real_close = runner._close
    def close_with_unproved_query(pi, job):
        assert real_close(pi, job) == 0
        return survivors  # synthetic unavailable/nonempty job measurement
    monkeypatch.setattr(runner, "_close", close_with_unproved_query)
    outcome = adapter.invoke(invocation(commands=[["python", "-c", "print('observed')"]]))
    assert outcome.outcome_unknown is True and outcome.capture_complete is False
    assert adapter.last_capture.reclaimed is False
    assert adapter.last_capture.status == "OUTCOME_UNKNOWN"
    assert adapter.last_capture.reason == "RECLAIM_UNKNOWN"
    assert json.loads(outcome.payload)["survivors"] == survivors


def test_native_pre_start_typed_refusal_still_has_no_process_capture(tmp_path: Path) -> None:
    from zonghe_runtime.runtime.native_commands import NativeCommandAdapter, NativeCommandConfig
    class NoStart:
        def run(self, *args, **kwargs):
            raise iso.IsolationUnavailable("ISOLATION_PROFILE_UNAVAILABLE", "synthetic refusal")
    adapter = NativeCommandAdapter(workspace_root=tmp_path,
        config=NativeCommandConfig(executables=(("python", sys.executable),)))
    adapter.isolation = NoStart()
    # A16 candidate: a pre-start isolation refusal is a DEMAND-PATH refusal (the dispatcher
    # set the plan before the dispatch). A plan-less (bare model) run_tests never reaches the
    # container at all — it runs the Core-admitted host plan — so the plan is what puts this
    # dispatch on the boundary that can refuse before any process exists.
    adapter.isolation_plan = dict(demand_id="demand-fake", check_id="check-fake",
        invocation_id="att-1",
        admit=lambda *, interpreter_path, execution_argv, execution_cwd: dict(
            admission_id="isolation-fake", interpreter_path=interpreter_path,
            interpreter_sha256="0" * 64, execution_argv=list(execution_argv),
            execution_cwd=execution_cwd))
    outcome = adapter.invoke(invocation(commands=[["python", "-c", "print('never')"]]))
    assert outcome.failed is True and outcome.outcome_unknown is False
    assert adapter.last_capture is None and outcome.effect_receipt == ""
    assert "PROCESS_ISOLATION_REFUSED" in outcome.payload


@pytest.mark.skipif(not RUNTIME or not Path(RUNTIME, "python.exe").is_file(),
                    reason="set ZONGHE_G03_RUNTIME to a dedicated interpreter copy")
def test_workspace_run_tests_post_resume_error_cannot_be_success(tmp_path: Path, monkeypatch) -> None:
    workspace = tree(tmp_path)
    runner = iso.ProcessIsolation(_config(tmp_path, RUNTIME))
    resumed = []
    real_resume = runner._resume
    def resume(pi):
        real_resume(pi)
        resumed.append(int(pi.dwProcessId))
    def fail_wait(*args):
        raise OSError("synthetic-private-wait-error")
    monkeypatch.setattr(runner, "_resume", resume)
    monkeypatch.setattr(runner, "_wait", fail_wait)
    adapter = RunTestsAdapter(workspace_root=workspace, isolation=runner)
    outcome = adapter.invoke(invocation(commands=[["python", "-c", "print('started')"]]))
    assert resumed
    assert outcome.outcome_unknown is True, outcome.payload
    assert outcome.capture_complete is False and outcome.failed is False
    assert "ISOLATION_WAIT_FAILED" in outcome.payload
    assert "synthetic-private" not in outcome.payload
    assert list(runner.config.staging_parent.iterdir()) == []


@pytest.mark.parametrize("consumer", ["native", "workspace"])
@pytest.mark.parametrize("facts", [
    {"exit_code": None},
    {"cancelled": True},
    {"output_truncated": True},
    {"reclaimed": False, "survivors": -1},
    {"reclaimed": False, "survivors": 2},
])
def test_isolation_consumers_never_turn_unknown_facts_into_success(tmp_path: Path, consumer: str, facts: dict) -> None:
    from zonghe_runtime.runtime.native_commands import NativeCommandAdapter, NativeCommandConfig
    defaults = dict(exit_code=0, stdout=b"observed", stderr=b"", timed_out=False, cancelled=False,
        staging=None, changes=[], process_id=4242, staged_cwd=str(tmp_path), reclaimed=True,
        survivors=0, output_truncated=False, receipt={"commands": [{"argv": ["python", "-I", "-B"], "exit": None}]})
    defaults.update(facts)
    class ReturnsMeasuredFacts:
        def run(self, *args, **kwargs):
            return iso.IsolatedRun(**defaults)
    if consumer == "native":
        adapter = NativeCommandAdapter(workspace_root=tmp_path,
            config=NativeCommandConfig(executables=(("python", sys.executable),)))
        adapter.isolation = ReturnsMeasuredFacts()
        # A16 candidate: the staged container is demand-only. This test exercises the
        # isolation-FACT consumer, which by the A16 contract is a demand-bound dispatch —
        # the adapter routes a plan-less (bare model) run_tests to the host plan instead
        # (an admission-less isolated run can never settle KNOWN; R117 attempt 5). The plan
        # here is the dispatcher-shaped binding the consumer runs under.
        adapter.isolation_plan = dict(demand_id="demand-fake", check_id="check-fake",
            invocation_id="att-1",
            admit=lambda *, interpreter_path, execution_argv, execution_cwd: dict(
                admission_id="isolation-fake", interpreter_path=interpreter_path,
                interpreter_sha256="0" * 64, execution_argv=list(execution_argv),
                execution_cwd=execution_cwd))
    else:
        adapter = RunTestsAdapter(workspace_root=tmp_path, isolation=ReturnsMeasuredFacts())
    outcome = adapter.invoke(invocation(commands=[["python", "-c", "print('placeholder')"]]))
    assert outcome.outcome_unknown is True, outcome.payload
    assert outcome.capture_complete is False and outcome.failed is False


@pytest.mark.skipif(not RUNTIME or not Path(RUNTIME, "python.exe").is_file(),
                    reason="set ZONGHE_G03_RUNTIME to a dedicated interpreter copy")
@pytest.mark.parametrize("failure", ["grant-exception", "grant-nonzero", "profile-nonzero", "staging-remains"])
def test_cleanup_failures_keep_started_facts_unknown_and_continue_cleanup(tmp_path: Path, monkeypatch, failure: str) -> None:
    from zonghe_runtime.runtime.native_commands import NativeCommandAdapter, NativeCommandConfig
    workspace = tree(tmp_path)
    runner = iso.ProcessIsolation(_config(tmp_path, RUNTIME))
    adapter = NativeCommandAdapter(workspace_root=workspace,
        config=NativeCommandConfig(executables=(("python", sys.executable),), max_timeout_s=60))
    adapter.isolation = runner
    real_icacls, real_delete, real_rmtree, real_run = iso._icacls, iso._userenv.DeleteAppContainerProfile, iso.shutil.rmtree, runner.run
    removed, profiles, staging_attempts, results = [], [], [], []
    def remove(*args):
        result = real_icacls(*args)
        if "/remove" in args:
            removed.append(True)
            if len(removed) == 1:
                if failure == "grant-exception":
                    raise OSError("synthetic-private-cleanup-detail")
                if failure == "grant-nonzero":
                    return 23
        return result
    def delete(name):
        profiles.append(True)
        result = real_delete(name)
        return 0x80004005 if failure == "profile-nonzero" else result
    def rmtree(path, *args, **kwargs):
        target = Path(path).resolve()
        assert target.is_relative_to(runner.config.staging_parent.resolve())
        assert target != runner.config.staging_parent.resolve()
        staging_attempts.append(target)
        if failure != "staging-remains":
            return real_rmtree(path, *args, **kwargs)
    def run(*args, **kwargs):
        result = real_run(*args, **kwargs)
        results.append(result)
        return result
    monkeypatch.setattr(iso, "_icacls", remove)
    monkeypatch.setattr(iso._userenv, "DeleteAppContainerProfile", delete)
    monkeypatch.setattr(iso.shutil, "rmtree", rmtree)
    monkeypatch.setattr(runner, "run", run)
    try:
        outcome = adapter.invoke(invocation(commands=[["python", "-c", "print('executed')"]]))
        assert outcome.outcome_unknown is True, outcome.payload
        assert outcome.failed is False and outcome.capture_complete is False
        assert "PROCESS_ISOLATION_REFUSED" not in outcome.payload and "synthetic-private" not in outcome.payload
        capture = adapter.last_capture
        assert capture is not None and capture.process_id > 0
        assert capture.execution_cwd.startswith(str(runner.config.staging_parent))
        assert capture.reclaimed is True and capture.reason == "ISOLATION_CLEANUP_FAILED"
        assert capture.status == "OUTCOME_UNKNOWN" and capture.exit_code is None
        assert len(removed) == 3 and len(profiles) == 1 and len(staging_attempts) == 1
        assert results and results[0].survivors == 0
        cleanup = results[0].receipt["cleanup"]
        print("CLEANUP_COMPONENT_FACTS", json.dumps(cleanup, sort_keys=True))
        assert any(item["code"] != "OK" for item in cleanup)
        assert any(item["component"] == "profile" for item in cleanup)
        assert any(item["component"] == "staging" for item in cleanup)
        assert "synthetic-private" not in json.dumps(results[0].receipt)
        if failure == "staging-remains":
            assert staging_attempts[0].exists()
        else:
            assert list(runner.config.staging_parent.iterdir()) == []
    finally:
        for target in staging_attempts:
            if target.exists():
                checked_parent = runner.config.staging_parent.resolve()
                assert target.resolve().is_relative_to(checked_parent) and target.resolve() != checked_parent
                real_rmtree(target)


@pytest.mark.skipif(not RUNTIME or not Path(RUNTIME, "python.exe").is_file(),
                    reason="set ZONGHE_G03_RUNTIME to a dedicated interpreter copy")
def test_prestart_refusal_survives_a_cleanup_exception_and_finishes_cleanup(tmp_path: Path, monkeypatch) -> None:
    from zonghe_runtime.runtime.native_commands import NativeCommandAdapter, NativeCommandConfig
    workspace = tree(tmp_path)
    runner = iso.ProcessIsolation(_config(tmp_path, RUNTIME))
    adapter = NativeCommandAdapter(workspace_root=workspace,
        config=NativeCommandConfig(executables=(("python", sys.executable),), max_timeout_s=60))
    adapter.isolation = runner
    real_icacls = iso._icacls
    removed = []
    def remove(*args):
        result = real_icacls(*args)
        if "/remove" in args:
            removed.append(True)
            if len(removed) == 1:
                raise OSError("synthetic-private-cleanup-detail")
        return result
    def refuse_launch(*args):
        raise iso.IsolationUnavailable("ISOLATION_CREATEPROCESS_FAILED", "synthetic typed refusal")
    monkeypatch.setattr(iso, "_icacls", remove)
    monkeypatch.setattr(runner, "_launch", refuse_launch)
    outcome = adapter.invoke(invocation(commands=[["python", "-c", "print('never')"]]))
    assert outcome.failed is True and outcome.outcome_unknown is False
    assert adapter.last_capture is None and outcome.effect_receipt == ""
    assert "ISOLATION_CREATEPROCESS_FAILED" in outcome.payload
    assert len(removed) == 3 and list(runner.config.staging_parent.iterdir()) == []


@pytest.mark.skipif(not RUNTIME or not Path(RUNTIME, "python.exe").is_file(),
                    reason="set ZONGHE_G03_RUNTIME to a dedicated interpreter copy")
def test_cleanup_refuses_a_staging_junction_to_an_outside_target(tmp_path: Path, monkeypatch) -> None:
    from zonghe_runtime.runtime.native_commands import NativeCommandAdapter, NativeCommandConfig
    workspace = tree(tmp_path)
    runner = iso.ProcessIsolation(_config(tmp_path, RUNTIME))
    adapter = NativeCommandAdapter(workspace_root=workspace,
        config=NativeCommandConfig(executables=(("python", sys.executable),), max_timeout_s=60))
    adapter.isolation = runner
    outside = tmp_path / "outside-cleanup-target"
    outside.mkdir()
    guard = outside / "synthetic-guard.txt"
    guard.write_text("preserve", encoding="utf-8")
    real_delete, real_run, real_rmtree = iso._userenv.DeleteAppContainerProfile, runner.run, iso.shutil.rmtree
    swapped, results = [], []
    def delete_then_swap(name):
        code = real_delete(name)
        original = next(runner.config.staging_parent.iterdir())
        preserved = runner.config.staging_parent / "preserved-original"
        original.rename(preserved)
        mklink("/J", original, outside)
        swapped.append((original, preserved))
        return code
    def run(*args, **kwargs):
        result = real_run(*args, **kwargs)
        results.append(result)
        return result
    monkeypatch.setattr(iso._userenv, "DeleteAppContainerProfile", delete_then_swap)
    monkeypatch.setattr(runner, "run", run)
    try:
        outcome = adapter.invoke(invocation(commands=[["python", "-c", "print('executed')"]]))
        assert outcome.outcome_unknown is True, outcome.payload
        assert adapter.last_capture.reclaimed is True and adapter.last_capture.reason == "ISOLATION_CLEANUP_FAILED"
        assert guard.read_text(encoding="utf-8") == "preserve"
        assert any(item["component"] == "staging" and item["code"] == "UNSAFE_TARGET"
                   for item in results[0].receipt["cleanup"])
    finally:
        for original, preserved in swapped:
            if original.exists():
                os.rmdir(original)  # remove only the synthetic junction, never its target
            if preserved.exists():
                parent = runner.config.staging_parent.resolve()
                assert preserved.resolve().is_relative_to(parent) and preserved.resolve() != parent
                real_rmtree(preserved)


@pytest.mark.skipif(not RUNTIME or not Path(RUNTIME, "python.exe").is_file(),
                    reason="set ZONGHE_G03_RUNTIME to a dedicated interpreter copy")
def test_combined_boundary_and_live_descendants_are_reclaimed_on_cancel(tmp_path: Path, monkeypatch) -> None:
    import ctypes
    import ctypes.wintypes as wintypes
    from threading import Event
    import time

    workspace = tree(tmp_path)
    outside = tmp_path / "outside-marker.txt"
    outside.write_text("outside preserved", encoding="utf-8")
    before = {path.relative_to(workspace).as_posix(): path.read_bytes()
              for path in workspace.rglob("*") if path.is_file()}
    cancel = Event()
    runner = iso.ProcessIsolation(_config(tmp_path, RUNTIME))
    child_script = (
        "import json,os,pathlib,subprocess,sys,time; "
        "grandchild=subprocess.Popen([sys.executable,'-I','-B','-c','import time; time.sleep(60)']); "
        "pathlib.Path('results/descendants.json').write_text(json.dumps({'child':os.getpid(),'grandchild':grandchild.pid})); "
        "time.sleep(60)"
    )
    script = (
        "import json,pathlib,subprocess,sys,time\n"
        "facts={}\n"
        "pathlib.Path('results/allowed.txt').write_text('legal output')\n"
        "facts['legal']=pathlib.Path('results/allowed.txt').read_text()\n"
        f"for key,path,mode in [('outside',{str(outside)!r},'read'),('tests','tests/test_app.py','write'),('source','src/app.py','write')]:\n"
        "    try:\n"
        "        target=pathlib.Path(path)\n"
        "        target.read_text() if mode=='read' else target.write_text('MUST NOT WRITE')\n"
        "    except PermissionError:\n"
        "        facts[key]='PermissionError'\n"
        "    else:\n"
        "        facts[key]='ESCAPED'\n"
        "print(json.dumps(facts),flush=True)\n"
        f"subprocess.Popen([sys.executable,'-I','-B','-c',{child_script!r}])\n"
        "time.sleep(60)\n"
    )
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    held_processes = []
    observed = {}
    real_wait = runner._wait

    def observe_then_cancel(pi, job, timeout_s, event):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            stage = next(runner.config.staging_parent.iterdir())
            marker = stage / "results/descendants.json"
            if marker.is_file():
                try:
                    descendants = json.loads(marker.read_text(encoding="utf-8"))
                except ValueError:
                    time.sleep(0.01)
                    continue
                if runner._survivors(job) >= 3:
                    break
            assert kernel.WaitForSingleObject(pi.hProcess, 0) == 258, "root process ended before positive control"
            time.sleep(0.01)
        else:
            raise AssertionError("live child/grandchild positive control never became observable")
        buffer = (ctypes.c_byte * (8 + ctypes.sizeof(ctypes.c_size_t) * 512))()
        returned = wintypes.DWORD()
        assert iso._kernel.QueryInformationJobObject(job, iso._JOB_OBJECT_BASIC_PROCESS_ID_LIST_CLASS,
            buffer, ctypes.sizeof(buffer), ctypes.byref(returned))
        count = ctypes.cast(buffer, ctypes.POINTER(wintypes.DWORD))[1]
        job_ids = set((ctypes.c_size_t * count).from_buffer(buffer, 8))
        expected_ids = {int(pi.dwProcessId), descendants["child"], descendants["grandchild"]}
        assert expected_ids <= job_ids
        for pid in sorted(expected_ids):
            handle = kernel.OpenProcess(0x00100000, False, pid)
            assert handle and kernel.WaitForSingleObject(handle, 0) == 258
            held_processes.append(handle)
        observed.update(parent=int(pi.dwProcessId), descendants=descendants, job_ids=sorted(job_ids))
        event.set()
        return real_wait(pi, job, timeout_s, event)

    monkeypatch.setattr(runner, "_wait", observe_then_cancel)
    try:
        result = runner.run(workspace, [["python", "-c", script]], ".", 45, cancel=cancel)
        assert observed and result.process_id == observed["parent"]
        assert json.loads(result.stdout.splitlines()[0]) == {
            "legal": "legal output", "outside": "PermissionError", "tests": "PermissionError", "source": "PermissionError"}
        assert result.cancelled is True and result.timed_out is False and result.exit_code is None
        assert result.reclaimed is True and result.survivors == 0
        assert not result.execution_error
        cleanup = result.receipt["cleanup"]
        assert cleanup and all(item["code"] == "OK" for item in cleanup)
        assert {item["component"] for item in cleanup} >= {
            "grant_0", "grant_1", "grant_2", "profile", "profile_path", "staging"}
        assert all(kernel.WaitForSingleObject(handle, 0) == 0 for handle in held_processes)
        assert outside.read_text(encoding="utf-8") == "outside preserved"
        assert {path.relative_to(workspace).as_posix(): path.read_bytes()
                for path in workspace.rglob("*") if path.is_file()} == before
        assert list(runner.config.staging_parent.iterdir()) == []
        print("G03_COMBINED", json.dumps(dict(observed=observed, receipt=result.receipt,
            cancelled=result.cancelled, reclaimed=result.reclaimed, survivors=result.survivors), sort_keys=True))
    finally:
        for handle in held_processes:
            kernel.CloseHandle(handle)

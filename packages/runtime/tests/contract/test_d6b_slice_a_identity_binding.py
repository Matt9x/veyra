"""D6b/G03.5 slice A -- native restricted execution, start-time handle & identity binding.

The owner-approved contract (D6B-G03.5-SYSTEM-PERMISSION-PLAN-2026-11-11.md section 1,
integrated slice A) is measured here as product behaviour, not as a window:

  POS  a legal restricted start binds the three identity facts (process-tree id from the
       Job Object, workspace identity as workspace_id + canonical path, reservation_id) at
       start time through ONE inherited read-only handle; the container child reads the
       facts from that handle, its measured one-way/sibling facts are recorded on the Host
       receipt (留痕), and the same three identities can be read back from the Core-side
       admission record and match the Host record;
  NEG  identity drift -- a binding that is NOT the Core admission's own identity (a stale
       receipt from another run, or a Host-invented workspace_id / reservation_id, or a
       canonical path that is not the admitted staging cwd) refuses BEFORE any process;
  NEG  handle exfiltration attempts are refused inside the container (write to the handle,
       open of the parent/sibling processes) and the refusal is recorded;
  REC  task terminal state reclamation is recorded as a tri-state receipt
       (closed / reclaimed / unknown) exactly as measured.

The Core mirror below is line-faithful to what `veritas.native_isolation.NativeIsolationService.admit`
echoes into `native_isolation_admissions.payload` (the fields slice A reads back); the store
dict stands for that table. Core itself is not touched by this slice (zero-change red line).

Job Object limits stay exactly the G03 existing contract (KILL_ON_JOB_CLOSE only -- Core
`process_tree.py` and Runtime `tool_adapters.py` deliberately set no memory/CPU limits), so
this slice adds none either.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import uuid

import pytest

from zonghe_runtime.runtime import process_isolation as iso
from zonghe_runtime.runtime.process_isolation import (
    IsolationBinding,
    IsolationUnavailable,
    ProcessIsolation,
)

pytestmark = pytest.mark.skipif(os.name != "nt", reason="AppContainer and job semantics are Windows-only")

PROBE = r'''
import ctypes, json, msvcrt, os, ctypes.wintypes as w


def test_identity_handle_attestation():
    attest = {"facts": None, "one_way": "NOT_PROBED", "parent_open": "NOT_PROBED",
              "job_flags": None, "job_pids": None, "env_identity_vars": None}
    try:
        handle = int(os.environ["ZONGHE_IDENTITY_HANDLE"])
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY)
        data = b""
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
        attest["facts"] = json.loads(data.decode("utf-8"))
        # one-way: the inherited handle must refuse a write (in only, read only)
        try:
            os.write(fd, b"tamper")
            attest["one_way"] = "ALLOWED"
        except OSError:
            attest["one_way"] = "REFUSED"
        # the child must not be able to reach the facts by any second channel: an env scan
        attest["env_identity_vars"] = sorted(k for k in os.environ if "IDENTITY" in k.upper())
    except Exception as exc:  # noqa: BLE001 - the attestation records the failure shape
        attest["read_error"] = type(exc).__name__

    # sibling/parent process enumeration must be refused by the container
    try:
        kernel = ctypes.windll.kernel32
        kernel.OpenProcess.restype = ctypes.c_void_p
        other = kernel.OpenProcess(0x1000, False, os.getppid())
        attest["parent_open"] = "ALLOWED" if other else "REFUSED"
        if other:
            kernel.CloseHandle(w.HANDLE(other))
    except Exception:
        attest["parent_open"] = "REFUSED"

    # the process tree identity: the child asks ITS OWN job (NULL handle)
    try:
        kernel = ctypes.windll.kernel32

        class _B(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64),
                        ("PerJobUserTimeLimit", ctypes.c_int64), ("LimitFlags", w.DWORD),
                        ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t),
                        ("ActiveProcessLimit", w.DWORD), ("Affinity", ctypes.c_size_t),
                        ("PriorityClass", w.DWORD), ("SchedulingClass", w.DWORD)]

        class _IO(ctypes.Structure):
            _fields_ = [(n, ctypes.c_ulonglong) for n in ("ReadOperationCount", "WriteOperationCount",
                        "OtherOperationCount", "ReadTransferCount", "WriteTransferCount",
                        "OtherTransferCount")]

        class _E(ctypes.Structure):
            _fields_ = [("Basic", _B), ("Io", _IO), ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]
        ext = _E()
        got = w.DWORD()
        if kernel.QueryInformationJobObject(None, 9, ctypes.byref(ext), ctypes.sizeof(ext),
                                            ctypes.byref(got)):
            attest["job_flags"] = int(ext.Basic.LimitFlags)
        buf = (ctypes.c_byte * (8 + 8 * 64))()
        if kernel.QueryInformationJobObject(None, 3, buf, ctypes.sizeof(buf), ctypes.byref(got)):
            # JOBOBJECT_BASIC_PROCESS_ID_LIST: two DWORDs (assigned, in-list), then the pids
            # as ULONG_PTR -- 8 bytes each on x64, so the array is read through c_ulonglong.
            words = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ulonglong))
            n_assigned = words[0] & 0xFFFFFFFF
            n_list = (words[0] >> 32) & 0xFFFFFFFF
            pids = [int(words[1 + i]) for i in range(n_list)]
            attest["job_pids"] = pids
            attest["job_assigned"] = int(n_assigned)
            attest["own_pid"] = os.getpid()
            # every member of this job is identified: a foreign process here would be a
            # containment break, so the attestation carries image name and parent pid
            ntdll = ctypes.WinDLL("ntdll")
            kernel.OpenProcess.restype = w.HANDLE
            images, ppids = {}, {}
            for pid in pids:
                h = kernel.OpenProcess(0x1000, False, pid)
                if not h:
                    images[str(pid)] = "<open-denied>"
                    ppids[str(pid)] = None
                    continue
                try:
                    b = ctypes.create_unicode_buffer(1024)
                    sz = w.DWORD(1024)
                    if kernel.QueryFullProcessImageNameW(h, 0, b, ctypes.byref(sz)):
                        images[str(pid)] = b.value
                    else:
                        images[str(pid)] = "<name-denied>"

                    class _PBI(ctypes.Structure):
                        _fields_ = [("ExitStatus", ctypes.c_void_p),
                                    ("PebBaseAddress", ctypes.c_void_p),
                                    ("AffinityMask", ctypes.c_size_t),
                                    ("BasePriority", ctypes.c_size_t),
                                    ("UniqueProcessId", ctypes.c_void_p),
                                    ("InheritedFromUniqueProcessId", ctypes.c_void_p)]
                    pbi = _PBI()
                    if ntdll.NtQueryInformationProcess(h, 0, ctypes.byref(pbi),
                                                       ctypes.sizeof(pbi), None) == 0:
                        ppids[str(pid)] = int(pbi.InheritedFromUniqueProcessId or 0)
                    else:
                        ppids[str(pid)] = None
                finally:
                    kernel.CloseHandle(w.HANDLE(h))
            attest["job_member_images"] = images
            attest["job_member_ppids"] = ppids
    except Exception as exc:  # noqa: BLE001
        attest["job_error"] = type(exc).__name__

    # record the attestation through the ONLY granted write area (staging results)
    out = os.path.join(os.environ["TMPDIR"], "..", "slice-a-attestation.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(attest, fh, sort_keys=True)

    # the negative controls fail the check INSIDE the container when containment is broken
    assert attest.get("one_way") == "REFUSED", attest
    assert attest.get("parent_open") == "REFUSED", attest
    assert attest.get("facts") is not None, attest
'''


def _workspace(tmp_path: Path, name: str = "workspace") -> Path:
    root = tmp_path / name
    (root / "src").mkdir(parents=True)
    (root / "tests").mkdir()
    (root / "src" / "app.py").write_text("value = 1\n", encoding="utf-8")
    (root / "tests" / "test_app.py").write_text("def test_app():\n    assert True\n", encoding="utf-8")
    return root


def _probe_workspace(tmp_path: Path) -> Path:
    root = _workspace(tmp_path)
    (root / "tests" / "test_probe.py").write_text("import pathlib\n\n" + PROBE, encoding="utf-8")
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


class _CoreAdmissionMirror:
    """Line-faithful echo of Core `NativeIsolationService.admit`'s receipt + payload row.

    `store` stands for `native_isolation_admissions.payload` -- the read-back surface the
    contract names. It records exactly what Core records and never invents a field.
    """

    def __init__(self, workspace_id: str, reservation_id: str, swap_cwd: Path | None = None):
        self.workspace_id = workspace_id
        self.reservation_id = reservation_id
        self.swap_cwd = swap_cwd
        self.store: dict[str, dict] = {}
        self.refusals: list[str] = []

    def admit(self, cwd, argv, *, task_id="task-slice-a", run_id="run-slice-a"):
        try:
            resolved = Path(cwd).resolve(strict=True)
        except OSError as exc:
            raise IsolationUnavailable("ISOLATION_STAGING_MISSING", str(exc)) from exc
        recorded = Path(self.swap_cwd).resolve() if self.swap_cwd is not None else resolved
        admission_id = "isolation-" + uuid.uuid4().hex
        payload = dict(
            admission_id=admission_id,
            demand_id="demand-" + uuid.uuid4().hex[:12],
            invocation_id="inv-" + uuid.uuid4().hex[:12],
            reservation_id=self.reservation_id,
            check_id="check-slice-a",
            interpreter_path="<mirror>",
            interpreter_sha256="0" * 64,
            execution_argv=list(argv),
            execution_cwd=str(recorded),
            policy_digest="0" * 64,
            expires_at="2099-01-01T00:00:00Z",
            task_id=task_id, run_id=run_id, workspace_id=self.workspace_id,
            authority_revision=1, engine_generation=1, holder="slice-a-holder",
            owner_epoch=1, authority_digest="0" * 64,
        )
        self.store[admission_id] = payload  # the Core-recorded row
        return payload

    def read_back(self, admission_id: str) -> dict:
        """What a Core reader gets back from native_isolation_admissions."""
        return json.loads(json.dumps(self.store[admission_id]))


def _binding_factory(mirror: _CoreAdmissionMirror, identity_dir: Path, mutate=None):
    def factory(receipt: dict):
        receipt = dict(receipt)
        if mutate is not None:
            mutate(receipt)
        return IsolationBinding.from_core_admission(receipt, identity_dir)
    return factory


def test_positive_three_identities_bound_read_back_and_recorded(tmp_path, runtime_root) -> None:
    """POS: legal start -> three identities via the one inherited handle; child measurement
    recorded; Core-record read-back matches the Host record; reclamation closed."""
    workspace = _probe_workspace(tmp_path)
    before = _hash_tree(workspace)
    mirror = _CoreAdmissionMirror("ws-slice-a", "res-slice-a")
    identity_dir = tmp_path / "identity-dir"
    identity_dir.mkdir()
    staging_parent = tmp_path / "staging-parent"
    staging_parent.mkdir()
    boundary = ProcessIsolation(_config(tmp_path, runtime_root))
    run = boundary.run(workspace, [["pytest", "-q", "-p", "no:cacheprovider", "tests/test_probe.py"]],
                       ".", timeout_s=180, max_output_bytes=65536,
                       admit=mirror.admit,
                       binding_factory=_binding_factory(mirror, identity_dir))
    assert run.exit_code == 0, run.receipt
    assert not run.execution_error, run.receipt

    receipt = run.receipt
    # 1. the Host record binds the three identities
    slice_a = receipt["slice_a"]
    binding = slice_a["binding"]
    assert binding["workspace_id"] == "ws-slice-a"
    assert binding["reservation_id"] == "res-slice-a"
    assert binding["job_object_id"] == "job-" + receipt["admission_id"]
    assert binding["workspace_canonical_path"] and Path(binding["workspace_canonical_path"]).is_absolute()

    # 2. the child measured the facts THROUGH the inherited handle and they match the Host
    assert slice_a["child_attestations"], "the child's measured attestation must be recorded"
    attestation = slice_a["child_attestations"][0]["attestation"]
    assert slice_a["child_attestations"][0]["facts_match"] is True
    assert attestation["facts"] == binding
    # the exfiltration attempts were refused inside the container and are on the record
    assert attestation["one_way"] == "REFUSED"
    assert attestation["parent_open"] == "REFUSED"
    assert attestation["env_identity_vars"] == ["ZONGHE_IDENTITY_HANDLE"]
    # the process-tree fact: the child sat in a KILL_ON_JOB_CLOSE job, and every member of
    # that job is its own tree (itself, plus the OS console host Windows gave it -- a direct
    # descendant). No foreign pid, no sibling from any other run, is enumerable.
    assert attestation["job_flags"] is not None and (attestation["job_flags"] & 0x00002000)
    assert attestation["own_pid"] in attestation["job_pids"]
    for pid, image in attestation["job_member_images"].items():
        if int(pid) == attestation["own_pid"]:
            continue
        assert image.endswith("conhost.exe"), (pid, image)
        assert attestation["job_member_ppids"][pid] == attestation["own_pid"], (pid, image)

    # 3. the same three identities read back from the Core-side record and match the Host
    core_row = mirror.read_back(receipt["admission_id"])
    core_identity = slice_a["core_admission_identity"]
    assert core_identity["admission_id"] == core_row["admission_id"] == receipt["admission_id"]
    assert core_identity["workspace_id"] == core_row["workspace_id"] == binding["workspace_id"]
    assert core_identity["reservation_id"] == core_row["reservation_id"] == binding["reservation_id"]
    assert core_identity["task_id"] == core_row["task_id"] == binding["task_id"]
    assert core_identity["run_id"] == core_row["run_id"] == binding["run_id"]
    assert os.path.normcase(core_identity["execution_cwd"]) == \
        os.path.normcase(core_row["execution_cwd"]) == \
        os.path.normcase(binding["workspace_canonical_path"])

    # 4. reclamation tri-state, measured: proven closed
    assert slice_a["reclamation"] == "CLOSED", slice_a["reclamation"]
    # 5. the identity fixture file is gone; the workspace is untouched; staging recovered
    assert not any(identity_dir.iterdir()), sorted(p.name for p in identity_dir.iterdir())
    assert _hash_tree(workspace) == before
    assert sorted(p.name for p in staging_parent.iterdir()) == []


@pytest.mark.parametrize("shape", ["stale_receipt", "workspace_id", "reservation_id", "canonical_path"])
def test_identity_drift_refused_before_any_process(tmp_path, runtime_root, shape) -> None:
    """NEG: a binding that is not the Core admission's own identity refuses BEFORE start.

    Shapes: a stale receipt minted by a PREVIOUS run of another workspace; a binding whose
    workspace_id / reservation_id was Host-invented; an admission that recorded a DIFFERENT
    staging cwd than the one actually launched (the swapped-workspace shape)."""
    workspace = _probe_workspace(tmp_path)
    before = _hash_tree(workspace)
    if shape == "canonical_path":
        # Core recorded another run's staging cwd: whatever this run stages, the receipt
        # cannot describe it, so the binding is not this admission's own identity.
        mirror = _CoreAdmissionMirror("ws-slice-a", "res-slice-a",
                                      swap_cwd=tmp_path / "somewhere-else")
    else:
        mirror = _CoreAdmissionMirror("ws-slice-a", "res-slice-a")
    identity_dir = tmp_path / "identity-dir"
    identity_dir.mkdir()
    staging_parent = tmp_path / "staging-parent"
    staging_parent.mkdir()

    # a receipt minted by a PREVIOUS run of another workspace (the stale-binding shape)
    other_workspace = _workspace(tmp_path, "other-workspace")
    (other_workspace / "staged").mkdir()
    stale_mirror = _CoreAdmissionMirror("ws-OTHER", "res-OTHER")
    stale_receipt = stale_mirror.admit(other_workspace / "staged", ["python", "-c", "1"])

    def mutate(receipt: dict) -> None:
        if shape == "stale_receipt":
            receipt.update(stale_receipt)
        elif shape == "workspace_id":
            receipt["workspace_id"] = "ws-MUTATED"
        elif shape == "reservation_id":
            receipt["reservation_id"] = "res-MUTATED"

    boundary = ProcessIsolation(_config(tmp_path, runtime_root))
    with pytest.raises(IsolationUnavailable) as refused:
        boundary.run(workspace, [["pytest", "-q", "-p", "no:cacheprovider", "tests/test_probe.py"]],
                     ".", timeout_s=180, admit=mirror.admit,
                     binding_factory=_binding_factory(mirror, identity_dir, mutate=mutate))
    assert refused.value.code == "ISOLATION_IDENTITY_DRIFT", refused.value
    # fail-closed: no process ever started
    assert not any(staging_parent.iterdir()), sorted(p.name for p in staging_parent.iterdir())
    assert _hash_tree(workspace) == before


def test_off_state_binds_nothing_and_leaks_no_identity_variable(tmp_path, runtime_root) -> None:
    """The default-OFF boundary must not bind or leak any identity fact."""
    root = _workspace(tmp_path)
    (root / "tests" / "test_off.py").write_text(
        "import json, os\n"
        "def test_no_identity_variable():\n"
        "    leaked = sorted(k for k in os.environ if 'IDENTITY' in k.upper())\n"
        "    assert leaked == [], leaked\n"
        "    with open(os.path.join(os.environ['TMPDIR'], '..', 'slice-a-attestation.json'), 'w') as fh:\n"
        "        json.dump({'env_identity_vars': leaked}, fh)\n", encoding="utf-8")
    boundary = ProcessIsolation(_config(tmp_path, runtime_root))
    run = boundary.run(root, [["pytest", "-q", "-p", "no:cacheprovider", "tests/test_off.py"]],
                       ".", timeout_s=180)
    assert run.exit_code == 0, run.receipt
    receipt = run.receipt
    assert receipt["identity_binding"] is None
    assert "slice_a" not in receipt
    assert not run.stdout or b"ZONGHE_IDENTITY_HANDLE" not in run.stdout


def test_multi_command_run_rebinds_the_identity_handle_for_every_command(tmp_path, runtime_root) -> None:
    """The binding holds at EVERY start: a second command still receives the identity facts
    through its own inherited read-only handle, and both are recorded."""
    root = _workspace(tmp_path)
    (root / "tests" / "test_probe.py").write_text("import pathlib\n\n" + PROBE, encoding="utf-8")
    mirror = _CoreAdmissionMirror("ws-slice-a", "res-slice-a")
    identity_dir = tmp_path / "identity-dir"
    identity_dir.mkdir()
    boundary = ProcessIsolation(_config(tmp_path, runtime_root))
    run = boundary.run(root, [["pytest", "-q", "-p", "no:cacheprovider", "tests/test_probe.py"],
                              ["pytest", "-q", "-p", "no:cacheprovider", "tests/test_probe.py"]],
                       ".", timeout_s=300, admit=mirror.admit,
                       binding_factory=_binding_factory(mirror, identity_dir))
    assert run.exit_code == 0, run.receipt
    assert len(run.receipt["commands"]) == 2
    # both commands were identity-bound: two child attestations, one per command, both
    # matching the Host's binding and each measured independently
    attestations = run.receipt["slice_a"]["child_attestations"]
    assert len(attestations) == 2, attestations
    assert [item["command_index"] for item in attestations] == [0, 1]
    assert all(item["facts_match"] for item in attestations)
    assert attestations[0]["attestation"]["facts"] == attestations[1]["attestation"]["facts"]
    assert attestations[0]["attestation"]["own_pid"] != attestations[1]["attestation"]["own_pid"]
    assert run.receipt["slice_a"]["reclamation"] == "CLOSED"


def test_reclamation_tri_state_unknown_when_survivors_unproven(tmp_path, runtime_root, monkeypatch) -> None:
    """A survivor measurement that cannot prove zero stays UNKNOWN, never CLOSED."""
    root = _workspace(tmp_path)
    mirror = _CoreAdmissionMirror("ws-slice-a", "res-slice-a")
    identity_dir = tmp_path / "identity-dir"
    identity_dir.mkdir()
    monkeypatch.setattr(ProcessIsolation, "_survivors", lambda self, job: -1)
    boundary = ProcessIsolation(_config(tmp_path, runtime_root))
    run = boundary.run(root, [["pytest", "-q", "-p", "no:cacheprovider", "tests"]],
                       ".", timeout_s=180, admit=mirror.admit,
                       binding_factory=_binding_factory(mirror, identity_dir))
    assert run.receipt["slice_a"]["reclamation"] == "UNKNOWN"
    assert run.reclaimed is False
    assert run.exit_code is None  # the run's effect is never presented as clean


def test_reclamation_tri_state_reclaimed_when_a_cleanup_step_is_unproven(tmp_path, runtime_root,
                                                                         monkeypatch) -> None:
    """Tree reclaimed (survivors proven zero) but a cleanup step unproven -> RECLAIMED."""
    root = _workspace(tmp_path)
    mirror = _CoreAdmissionMirror("ws-slice-a", "res-slice-a")
    identity_dir = tmp_path / "identity-dir"
    identity_dir.mkdir()

    real_icacls = iso._icacls

    def icacls_remove_fails(*arguments: str) -> int:
        if "/remove" in arguments:
            return 1  # the ACL revoke could not be proven
        return real_icacls(*arguments)

    monkeypatch.setattr(iso, "_icacls", icacls_remove_fails)
    boundary = ProcessIsolation(_config(tmp_path, runtime_root))
    run = boundary.run(root, [["pytest", "-q", "-p", "no:cacheprovider", "tests"]],
                       ".", timeout_s=180, admit=mirror.admit,
                       binding_factory=_binding_factory(mirror, identity_dir))
    slice_a = run.receipt["slice_a"]
    assert slice_a["reclamation"] == "RECLAIMED", slice_a
    # the tree itself WAS reclaimed; the unproven part is a cleanup step, named in the receipt
    assert run.reclaimed is True
    assert any(item["code"] != "OK" for item in run.receipt["cleanup"])
    assert run.exit_code is None  # an unproven cleanup is never a clean success

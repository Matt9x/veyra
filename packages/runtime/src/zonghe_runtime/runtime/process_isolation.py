"""G03.4 — a default-OFF process boundary for `run_tests`.

**What this is.** The Runtime port of the window-A–D boundary: a command is not started in the
host's context at all. The workspace is scanned for reparse points, multi-link files and
unidentifiable entries **before any ACL grant**; an accepted tree is copied into a private,
exclusively created staging root as ordinary single-link files; the copy is re-verified immediately
before start; the child runs in an AppContainer with no capabilities, inside a
`KILL_ON_JOB_CLOSE` Job Object, against the staging root only. The staged write grant is limited to `staging/results/`; Windows also supplies the per-run
AppContainer profile temporary directory. Python tempfile uses `results/temp` via TMPDIR.

**What it is not.** It is not on by default and it does not replace anything. `RunTestsAdapter` uses
it only when the trusted Host config enables it; with the flag absent the adapter's existing
`subprocess.run` path is unchanged byte-for-byte. It is not a claim that the product is sandboxed —
staged names and read-only inputs stay pinned through the bounded reclamation attempt.
A proven empty job precedes normal pin release; unproven reclamation remains UNKNOWN. This does not protect
against a privileged or malicious same-user host, mutable ancestors, interpreter mutation, or
arbitrary merge-back. The staging parent and interpreter remain trusted host inputs.

**Scope of this first wiring.** `run_tests` only. `run_command` remains under PROCESS-SCOPE-01's
refusal until product acceptance: a test command is the case where "protected path present" must not
mean "cannot verify", whereas `run_command` can write anywhere and its write semantics (merge back
into the workspace) are not implemented here. A command that writes outside `results/` fails in the
container rather than being merged back.

**Failure is never silently successful.** Unproved profile creation, ACL grant, job assignment
or pre-start verification refuses before execution. After execution, errors or unproved cleanup
retain actual process facts and settle UNKNOWN. Cleanup continues independently with bounded
checks; it does not promise perpetual pins under OS failure. There is no unconfined fallback.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
if os.name == "nt":
    import ctypes.wintypes as w
else:
    w = None
import re
import shutil
import stat
import subprocess
import sys
import threading
import time
import uuid
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping, Sequence

REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
ISOLATION_SCHEMA = "zonghe.process-isolation/1"

# ======================================================================================
# R57 D6b slices A / C / B -- product implementation, DEFAULT OFF.
# Nothing here runs unless the trusted Host explicitly supplies a binding_factory.
# ======================================================================================

WRITEBACK_BYTE_CAP = 1024 * 1024


class WritebackRefused(RuntimeError):
    """A named, pre-write refusal. Target bytes and journal stay unchanged."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class SupplyManifest:
    """Slice C: python.exe digest is SEPARATE from the whole-manifest digest."""

    python_exe_sha256: str
    entries: dict
    root: str
    closed: bool = False

    @property
    def whole_manifest_sha256(self) -> str:
        return hashlib.sha256(json.dumps(self.entries, sort_keys=True,
                                         separators=(",", ":")).encode("utf-8")).hexdigest()

    def verify(self, point: str) -> None:
        """Two verification points: after build and immediately before start."""
        root = Path(self.root)
        if self.closed:
            from .native_paths import NativePathRefused, reject_reparse_segments

            found = set()
            try:
                reject_reparse_segments(root)
                for directory, dirs, files in os.walk(root, followlinks=False):
                    for name in dirs + files:
                        item = Path(directory) / name
                        reject_reparse_segments(item)
                    for name in files:
                        found.add((Path(directory) / name).relative_to(root).as_posix())
                    if len(found) > len(self.entries) + 1:
                        raise IsolationUnavailable("ISOLATION_SUPPLY_MANIFEST_CHANGED")
            except (NativePathRefused, OSError):
                raise IsolationUnavailable("ISOLATION_SUPPLY_MANIFEST_CHANGED") from None
            if found != set(self.entries) | {"python.exe"}:
                raise IsolationUnavailable("ISOLATION_SUPPLY_MANIFEST_CHANGED")
        if not (root / "python.exe").is_file():
            raise IsolationUnavailable("ISOLATION_RUNTIME_INVALID")
        if _file_sha256(root / "python.exe") != self.python_exe_sha256:
            raise IsolationUnavailable("ISOLATION_INTERPRETER_CHANGED", point)
        for rel, digest in self.entries.items():
            path = root / rel
            if not path.is_file() or _file_sha256(path) != digest:
                raise IsolationUnavailable("ISOLATION_INTERPRETER_CHANGED", point)


class ControlledWriteback:
    """Slice B: the ONLY Host channel that writes into the real workspace.

    journal-first, allowed_paths bound to Core-admitted ordinary files,
    preimage + sha256 + byte cap, three named out-of-scope refusals BEFORE any
    write, post-write on-disk digest check, per-file partial progress, and a
    settlement state that never claims KNOWN when the disk disagrees.
    """

    def __init__(self, workspace: Path, allowed: set, protected: set, journal_dir: Path):
        self.workspace = Path(workspace)
        self.allowed = set(allowed)
        self.protected = set(protected)
        self.journal_dir = Path(journal_dir)
        self.journal: dict = {}
        self.written: list = []

    def _target(self, rel: str) -> Path:
        if Path(rel).is_absolute():
            raise WritebackRefused("WRITEBACK_ABSOLUTE_PATH_REFUSED")
        if ".." in Path(rel).parts:
            raise WritebackRefused("WRITEBACK_PARENT_TRAVERSAL_REFUSED")
        if rel in self.protected or rel.startswith("tests/"):
            raise WritebackRefused("WRITEBACK_PROTECTED_PATH_REFUSED")
        if rel not in self.allowed:
            raise WritebackRefused("WRITEBACK_NOT_IN_ALLOWED_PATHS")
        return self.workspace / rel

    def write(self, rel: str, content: bytes, *, preimage: bytes) -> dict:
        target = self._target(rel)  # every refusal precedes ANY target write
        if len(content) > WRITEBACK_BYTE_CAP:
            raise WritebackRefused("WRITEBACK_BYTE_CAP_REFUSED")
        before = target.read_bytes() if target.is_file() else None
        if before is None:
            raise WritebackRefused("WRITEBACK_TARGET_MISSING")
        if before != preimage:
            raise WritebackRefused("WRITEBACK_PREIMAGE_CONFLICT")
        digest = hashlib.sha256(content).hexdigest()
        invocation = "wb-" + uuid.uuid4().hex[:12]
        record = {"state": "PENDING", "target": rel,
                  "preimage_sha256": hashlib.sha256(before).hexdigest(),
                  "planned_sha256": digest, "bytes": len(content)}
        self.journal[invocation] = record
        (self.journal_dir / (invocation + ".json")).write_text(
            json.dumps(record, sort_keys=True), encoding="utf-8")
        target.write_bytes(content)  # the single actual write
        known = _file_sha256(target) == digest
        record["state"] = "SETTLED_KNOWN" if known else "UNKNOWN"
        # The journal is the durable fact, not the in-memory dict: a crash between the
        # write and this settlement must leave PENDING behind (an honest UNKNOWN to the
        # recovery reader), never a rewritten-but-unrecorded target.
        (self.journal_dir / (invocation + ".json")).write_text(
            json.dumps(record, sort_keys=True), encoding="utf-8")
        self.written.append(rel)
        return {"invocation": invocation, "state": record["state"],
                "on_disk_digest_matches": known}


@dataclass(frozen=True)
class IsolationBinding:
    """Slice A + D: ONE Core admission binds the three identities.

    `identity_dir` is Host-owned with NO container ACL; the child reaches the
    facts only through the single read-only inherited handle (IN only).
    """

    job_object_id: str
    workspace_id: str
    reservation_id: str
    admission_id: str
    run_id: str
    task_id: str
    identity_dir: str
    supply: SupplyManifest | None = None
    writeback: ControlledWriteback | None = None

    @classmethod
    def from_core_admission(cls, result: dict, identity_dir: Path,
                           *, supply=None, writeback=None) -> "IsolationBinding":
        """The three identities come from the Core-issued admission receipt."""
        required = ("workspace_id", "reservation_id", "admission_id", "run_id", "task_id")
        missing = [k for k in required if not result.get(k)]
        if missing:
            raise IsolationUnavailable("ISOLATION_ADMISSION_INCOMPLETE", ",".join(missing))
        return cls(job_object_id="job-" + result["admission_id"],
                   workspace_id=result["workspace_id"],
                   reservation_id=result["reservation_id"],
                   admission_id=result["admission_id"],
                   run_id=result["run_id"], task_id=result["task_id"],
                   identity_dir=str(identity_dir), supply=supply, writeback=writeback)

    def facts(self, cwd: Path) -> dict:
        return {"job_object_id": self.job_object_id,
                "workspace_id": self.workspace_id,
                "workspace_canonical_path": str(Path(cwd).resolve()),
                "reservation_id": self.reservation_id,
                "admission_id": self.admission_id,
                "run_id": self.run_id, "task_id": self.task_id}


def _binding_drift(binding: IsolationBinding, admission: Mapping[str, object], cwd: Path) -> str:
    """How a binding differs from the Core admission that produced it, or ``''`` when it IS it.

    Slice A: the three identity facts are Core's, never Host-invented. A binding built from a
    stale receipt (another run), with an invented field, or pointing at a workspace the
    admission never minted is identity drift and must refuse before any process exists.
    """
    for name, bound in (("admission_id", binding.admission_id),
                        ("workspace_id", binding.workspace_id),
                        ("reservation_id", binding.reservation_id),
                        ("task_id", binding.task_id),
                        ("run_id", binding.run_id)):
        if bound != admission.get(name):
            return f"{name}: binding={bound!r} core={admission.get(name)!r}"
    core_cwd = admission.get("execution_cwd")
    if core_cwd is not None:
        canonical = str(Path(cwd).resolve())
        if os.path.normcase(canonical) != os.path.normcase(str(Path(str(core_cwd)).resolve())):
            return f"workspace_canonical_path: binding={canonical!r} core={core_cwd!r}"
    return ""


def _reclamation_state(run_result: IsolatedRun, cleanup: Sequence[Mapping[str, str]]) -> str:
    """The honest tri-state of one terminal task's reclamation, from measured facts only.

    CLOSED: the job was proven empty (survivors 0, `reclaimed` measured true) AND every
    cleanup step (handle close, ACL revoke, profile delete, identity fixture, staging
    removal) proved OK. RECLAIMED: the tree itself was proven terminated and the job empty,
    but some cleanup step stayed unproven. UNKNOWN: the reclamation itself is unproven --
    the survivor list was unreadable, a survivor persisted past the bounded wait, or the
    job was never proven empty. Nothing here is asserted that was not measured.
    """
    if not run_result.reclaimed or run_result.survivors != 0:
        return "UNKNOWN"
    others_ok = all(item.get("code") == "OK" for item in cleanup)
    return "CLOSED" if others_ok else "RECLAIMED"


def _record_child_attestation(slice_a_record: dict, index: int, binding: IsolationBinding,
                              cwd: Path, results: Path) -> None:
    """Record (留痕) the child's measured identity facts when it wrote its attestation.

    The attestation file is EVIDENCE, not a security decision: the container child could
    write anything into its granted results area, so the Host compares the attested facts
    against its own binding and records the comparison rather than trusting the content.
    The file is removed after the read so each command's attestation is its own.
    """
    path = results / "slice-a-attestation.json"
    try:
        raw = path.read_bytes()
        parsed = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError):
        return
    facts_match = isinstance(parsed, dict) and parsed.get("facts") == binding.facts(cwd)
    slice_a_record["child_attestations"].append(
        {"command_index": index, "attestation": parsed, "facts_match": facts_match})
    try:
        path.unlink()
    except OSError:
        pass

#: The trusted Host's isolation decision lives in a **sidecar** file beside `host.json`.
#:
#: It cannot live inside `host.json`: Core validates that file as `HostConfig` with
#: `extra="forbid"`, so an extra key makes Core refuse the handshake (measured: "Core response
#: unavailable"). The sidecar is still the Host's file, in the Host's directory, and its absence
#: means OFF.
HOST_CONFIG_KEY = "process_isolation"
SIDECAR_NAME = "process-isolation.json"
DEFAULT_PROFILE_PREFIX = "zonghe-g03"
RESERVED_OUTPUT_DIR = "results"


class IsolationError(RuntimeError):
    """Base for every typed isolation failure. The code is the only thing callers decide on."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        super().__init__(f"{code}: {detail}".strip() if detail else code)


class IsolationUnavailable(IsolationError):
    """The boundary could not be proved. The caller must refuse, not fall back."""


class StageRefused(IsolationError):
    """The tree may not be staged: a link, a reparse point or a moving identity."""


class CodingPublishRefused(IsolationError):
    """A managed publication refusal with a machine-readable cause."""


# ======================================================================================
# Configuration — default OFF
# ======================================================================================


@dataclass(frozen=True)
class IsolationConfig:
    """The trusted Host's decision. Constructed only from its config file."""

    enabled: bool = False
    runtime_root: Path | None = None
    profile_prefix: str = DEFAULT_PROFILE_PREFIX
    staging_parent: Path | None = None
    timeout_s: int = 300
    extension_protected_roots: tuple[Path, ...] = ()

    @classmethod
    def from_host_file(cls, host_path: Path) -> "IsolationConfig":
        """Read the sidecar beside `host.json`. No sidecar means OFF; a malformed one refuses."""
        sidecar = Path(host_path).parent / SIDECAR_NAME
        if not sidecar.exists():
            return cls()
        try:
            raw = json.loads(sidecar.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise IsolationUnavailable("ISOLATION_CONFIG_INVALID", f"{sidecar}: {exc}") from exc
        if not isinstance(raw, dict):
            raise IsolationUnavailable("ISOLATION_CONFIG_INVALID", "the sidecar must hold an object")
        return cls.from_host({HOST_CONFIG_KEY: raw})

    @classmethod
    def from_host(cls, host: Mapping[str, object] | None) -> "IsolationConfig":
        """Read the `process_isolation` object; anything ambiguous is a configuration refusal.

        Absent key (or a null value) is OFF. A present object must say `enabled` explicitly, and
        an enabled config must name a dedicated `runtime_root` — the container needs read/execute
        on an interpreter copy, and the host interpreter's ACL must not be widened for it.
        """
        if not isinstance(host, Mapping):
            return cls()
        raw = host.get(HOST_CONFIG_KEY)
        if raw is None:
            return cls()
        if not isinstance(raw, Mapping):
            raise IsolationUnavailable("ISOLATION_CONFIG_INVALID", "process_isolation must be an object")
        if "enabled" not in raw or type(raw.get("enabled")) is not bool:
            raise IsolationUnavailable("ISOLATION_CONFIG_INVALID", "process_isolation.enabled must be a boolean")
        if not raw["enabled"]:
            return cls(enabled=False)
        runtime = raw.get("runtime_root")
        if type(runtime) is not str or not runtime.strip():
            raise IsolationUnavailable(
                "ISOLATION_RUNTIME_REQUIRED",
                "process_isolation.runtime_root must name a dedicated interpreter copy",
            )
        root = Path(runtime).expanduser().resolve()
        if not (root / "python.exe").is_file():
            raise IsolationUnavailable("ISOLATION_RUNTIME_INVALID", f"{root} has no python.exe")
        parent = raw.get("staging_parent")
        if type(parent) is not str or not parent.strip():
            raise IsolationUnavailable(
                "ISOLATION_STAGING_REQUIRED",
                "process_isolation.staging_parent must name a host-owned directory",
            )
        staging_parent = Path(parent).expanduser().resolve()
        if not staging_parent.is_dir():
            raise IsolationUnavailable("ISOLATION_STAGING_INVALID", f"{staging_parent} is not a directory")
        timeout = raw.get("timeout_s", 300)
        if type(timeout) is not int or not 1 <= timeout <= 3600:
            raise IsolationUnavailable("ISOLATION_CONFIG_INVALID", "timeout_s must be 1..3600")
        prefix = raw.get("profile_prefix", DEFAULT_PROFILE_PREFIX)
        if type(prefix) is not str or not prefix or any(c in prefix for c in "\\/:"):
            raise IsolationUnavailable("ISOLATION_CONFIG_INVALID", "profile_prefix must be a plain name")
        return cls(enabled=True, runtime_root=root, profile_prefix=prefix,
                   staging_parent=staging_parent, timeout_s=timeout)


# ======================================================================================
# File identity — the same rules the window-D prototype measured
# ======================================================================================


@dataclass(frozen=True)
class EntryIdentity:
    relative: str
    is_dir: bool
    reparse: bool
    links: int
    volume_serial: int | None
    file_index: int | None
    size: int
    #: Content digest for regular files, empty for directories. A same-size in-place edit keeps
    #: the identity and the size, so identity alone cannot answer "did this file change?".
    digest: str = ""

    def same_file(self, other: "EntryIdentity") -> bool:
        return (
            self.is_dir == other.is_dir
            and self.volume_serial == other.volume_serial
            and self.file_index == other.file_index
        )


@dataclass
class ScanResult:
    root: Path
    root_identity: EntryIdentity | None = None
    entries: dict[str, EntryIdentity] = field(default_factory=dict)
    refusals: list[dict] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.refusals


def _windows_only() -> None:
    if os.name != "nt":
        raise IsolationUnavailable("ISOLATION_UNSUPPORTED_PLATFORM", "Windows AppContainer only")


if os.name == "nt":  # pragma: no cover - exercised by the Windows contract tests
    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)

    class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", w.DWORD), ("ftCreationTime", w.FILETIME),
            ("ftLastAccessTime", w.FILETIME), ("ftLastWriteTime", w.FILETIME),
            ("dwVolumeSerialNumber", w.DWORD), ("nFileSizeHigh", w.DWORD),
            ("nFileSizeLow", w.DWORD), ("nNumberOfLinks", w.DWORD),
            ("nFileIndexHigh", w.DWORD), ("nFileIndexLow", w.DWORD),
        ]

    _kernel.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
    _kernel.CreateFileW.restype = w.HANDLE
    _kernel.GetFileInformationByHandle.argtypes = [w.HANDLE, ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION)]
    _kernel.GetFileInformationByHandle.restype = w.BOOL
    _kernel.CloseHandle.argtypes = [w.HANDLE]
    _kernel.CloseHandle.restype = w.BOOL
    _kernel.QueryInformationJobObject.argtypes = [
        w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD)]
    _kernel.QueryInformationJobObject.restype = w.BOOL

    _FILE_SHARE_ALL = 0x1 | 0x2 | 0x4
    _OPEN_EXISTING = 3
    _FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    _FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    _GENERIC_READ = 0x80000000
    #: A hold keeps the object's NAME in place: Windows refuses rename/replace/delete while any
    #: open handle omits `FILE_SHARE_DELETE` (measured: WinError 32 on the staging root and on a
    #: staged file). WRITE sharing stays granted so the container can still create files inside.
    _HOLD_SHARE = 0x1 | 0x2
    _JOB_OBJECT_BASIC_PROCESS_ID_LIST_CLASS = 3


def _file_identity(path: Path) -> tuple[int | None, int | None, int, bool]:
    """(volume serial, file index, hard-link count, reparse attribute) from a real handle."""
    _windows_only()
    # Always open the entry itself, including a file symlink installed during a race.
    flags = _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT
    handle = _kernel.CreateFileW(str(path), 0, _FILE_SHARE_ALL, None, _OPEN_EXISTING, flags, None)
    if not handle or handle == _INVALID_HANDLE_VALUE:
        return None, None, 0, False
    try:
        info = _BY_HANDLE_FILE_INFORMATION()
        if not _kernel.GetFileInformationByHandle(handle, ctypes.byref(info)):
            return None, None, 0, False
        index = (int(info.nFileIndexHigh) << 32) | int(info.nFileIndexLow)
        return (int(info.dwVolumeSerialNumber), index, int(info.nNumberOfLinks),
                bool(int(info.dwFileAttributes) & REPARSE_POINT))
    finally:
        _kernel.CloseHandle(handle)


def identify(root: Path, relative: str, *, max_bytes: int | None = None) -> EntryIdentity:
    """Identity or a typed refusal. An unreadable entry is never treated as identified."""
    path = root / relative
    try:
        state = os.lstat(path)
    except OSError as exc:
        raise StageRefused("ENTRY_UNREADABLE", f"{relative}: {exc}") from exc
    attrs = getattr(state, "st_file_attributes", 0)
    volume, index, links, handle_reparse = _file_identity(path)
    if volume is None or index is None:
        # `same_file` compares two `None`s as equal, so an unidentifiable entry would read as
        # "unchanged" forever. Window-D review finding F2.
        raise StageRefused("ENTRY_IDENTITY_UNAVAILABLE", f"{relative}: no file identity from a handle")
    is_dir = stat.S_ISDIR(state.st_mode)
    digest = ""
    if not is_dir:
        try:
            if max_bytes is None:
                data = path.read_bytes()
            else:
                from .native_paths import NativePathRefused, reject_reparse_segments, verified_read

                if not stat.S_ISREG(state.st_mode) or state.st_size > max_bytes:
                    raise StageRefused("STAGING_INPUT_LIMIT", relative)
                try:
                    with verified_read(path, reject_reparse_segments) as stream:
                        data = stream.read(max_bytes + 1)
                except NativePathRefused:
                    raise StageRefused("STAGING_INPUT_REFUSED", relative) from None
                if len(data) > max_bytes:
                    raise StageRefused("STAGING_INPUT_LIMIT", relative)
            digest = hashlib.sha256(data).hexdigest()
        except OSError as exc:
            raise StageRefused("ENTRY_UNREADABLE", f"{relative}: {exc}") from exc
    return EntryIdentity(
        relative=relative,
        is_dir=is_dir,
        reparse=bool(attrs & REPARSE_POINT) or handle_reparse,
        links=links or int(getattr(state, "st_nlink", 1)),
        volume_serial=volume,
        file_index=index,
        size=int(state.st_size),
        digest=digest,
    )


def scan(root: Path) -> ScanResult:
    """Walk the tree and refuse links BEFORE any ACL grant.

    A refused reparse directory is pruned rather than walked: the scan must not read outside the
    tree it is judging, and a junction loop must not become an endless walk. (Window D measured
    that `os.walk` does descend into junctions on this platform.)
    """
    _windows_only()
    root = Path(root)
    result = ScanResult(root=root)
    try:
        result.root_identity = identify(root.parent, root.name)
    except StageRefused as refused:
        result.refusals.append({"relative": ".", "code": refused.code, "detail": str(refused)})
    if result.root_identity is not None and result.root_identity.reparse:
        result.refusals.append({
            "relative": ".", "code": "ROOT_REPARSE_POINT_REFUSED",
            "detail": "the staging root itself is a junction or symlink",
        })
    for current, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        for name in sorted(dirs + files):
            path = current_path / name
            relative = path.relative_to(root).as_posix()
            try:
                identity = identify(root, relative)
            except StageRefused as refused:
                result.refusals.append({"relative": relative, "code": refused.code, "detail": str(refused)})
                continue
            result.entries[relative] = identity
            if identity.reparse:
                result.refusals.append({
                    "relative": relative, "code": "REPARSE_POINT_REFUSED",
                    "detail": "a junction or symlink may reach a target outside the staging root",
                })
                if name in dirs:
                    dirs.remove(name)
            elif not identity.is_dir and identity.links > 1:
                result.refusals.append({
                    "relative": relative, "code": "MULTI_LINK_REFUSED",
                    "detail": f"file has {identity.links} hard links; a second name can carry a write outside",
                })
    return result


def _scan_admitted_inputs(root: Path, expected: Mapping[str, str], cwd: str) -> ScanResult:
    from .native_paths import NativePathRefused, reject_reparse_segments, sensitive_path

    _windows_only()
    root = Path(root)
    if not expected or len(expected) > 64:
        raise StageRefused("STAGING_INPUT_LIMIT")
    try:
        reject_reparse_segments(root)
    except NativePathRefused:
        raise StageRefused("STAGING_INPUT_REFUSED") from None
    result = ScanResult(root=root, root_identity=identify(root.parent, root.name))
    names = set()
    for raw in (*expected, cwd):
        path = Path(raw)
        if raw == "." and raw == cwd and raw not in expected:
            continue
        if (not raw or path.anchor or path.as_posix() != raw or ".." in path.parts
                or any(":" in part for part in path.parts)
                or _is_result_entry(raw) or sensitive_path(path)):
            raise StageRefused("STAGING_INPUT_REFUSED", raw)
        names.add(raw)
        names.update(parent.as_posix() for parent in path.parents if parent != Path("."))
    if len(names) > 256 or len({name.casefold() for name in names}) != len(names):
        raise StageRefused("STAGING_INPUT_LIMIT")
    remaining = 8 * 1024 * 1024
    for name in sorted(names, key=lambda path: (path.count("/"), path)):
        identity = identify(root, name, max_bytes=remaining)
        if identity.reparse or (not identity.is_dir and identity.links != 1):
            raise StageRefused("STAGING_INPUT_REFUSED", name)
        if (name in expected and (identity.is_dir or identity.digest != expected[name])
                or name not in expected and not identity.is_dir):
            raise StageRefused("STAGING_INPUT_CHANGED", name)
        if not identity.is_dir:
            remaining -= identity.size
        result.entries[name] = identity
    return result


def verify_unchanged(scanned: ScanResult) -> list[dict]:
    """Re-read the tree immediately before start. Any non-empty list means do not start."""
    _windows_only()
    changes: list[dict] = []
    root = scanned.root
    if scanned.root_identity is not None:
        if not os.path.lexists(root):
            changes.append({"relative": ".", "change": "ROOT_DISAPPEARED"})
        else:
            try:
                after_root = identify(root.parent, root.name)
            except StageRefused as refused:
                changes.append({"relative": ".", "change": refused.code})
            else:
                if after_root.reparse and not scanned.root_identity.reparse:
                    changes.append({"relative": ".", "change": "ROOT_BECAME_REPARSE_POINT"})
                elif not after_root.same_file(scanned.root_identity):
                    changes.append({"relative": ".", "change": "ROOT_IDENTITY_CHANGED"})
    for relative, before in scanned.entries.items():
        path = root / relative
        if not os.path.lexists(path):
            changes.append({"relative": relative, "change": "DISAPPEARED"})
            continue
        try:
            after = identify(root, relative)
        except StageRefused as refused:
            changes.append({"relative": relative, "change": refused.code})
            continue
        if after.reparse and not before.reparse:
            changes.append({"relative": relative, "change": "BECAME_REPARSE_POINT"})
        elif after.links != before.links:
            changes.append({"relative": relative, "change": "LINK_COUNT_CHANGED",
                            "before": before.links, "after": after.links})
        elif not after.same_file(before):
            changes.append({"relative": relative, "change": "FILE_IDENTITY_CHANGED"})
        elif after.size != before.size and not before.is_dir:
            changes.append({"relative": relative, "change": "SIZE_CHANGED"})
        elif not before.is_dir and after.digest != before.digest:
            changes.append({"relative": relative, "change": "CONTENT_CHANGED"})
    for relative in sorted(set(scan(root).entries) - set(scanned.entries)):
        changes.append({"relative": relative, "change": "APPEARED_AFTER_SCAN"})
    return changes


def materialize(scanned: ScanResult, destination: Path, *, bounded: bool = False) -> dict:
    """Copy an accepted tree into a private, exclusively created staging root.

    The scan is a record of the tree at scan time, not a promise about the tree at copy time, so
    every source entry is re-identified immediately before and after its read (window-D review
    finding F1: without this, a file swapped for a hardlink had its OUTSIDE bytes copied in).
    """
    _windows_only()
    if not scanned.ok:
        raise StageRefused("SCAN_REFUSED", "; ".join(item["code"] for item in scanned.refusals))
    destination = Path(destination)
    destination.mkdir(parents=False, exist_ok=False)  # exclusive: fails if anything exists
    copied: list[dict] = []
    for relative, identity in scanned.entries.items():
        source = scanned.root / relative
        target = destination / relative
        budget = None if not bounded else (0 if identity.is_dir else identity.size)
        current = identify(scanned.root, relative, max_bytes=budget) if bounded else identify(scanned.root, relative)
        if current.reparse:
            raise StageRefused("SOURCE_BECAME_REPARSE_POINT", relative)
        if identity.is_dir:
            if not current.same_file(identity):
                raise StageRefused("SOURCE_CHANGED_SINCE_SCAN", relative)
            target.mkdir(parents=True, exist_ok=True)
            continue
        if current.links != 1:
            raise StageRefused("SOURCE_LINK_COUNT_CHANGED", f"{relative}: links={current.links}")
        if not current.same_file(identity) or current.size != identity.size:
            raise StageRefused("SOURCE_CHANGED_SINCE_SCAN", relative)
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            if bounded:
                from .native_paths import NativePathRefused, reject_reparse_segments, verified_read

                try:
                    with verified_read(source, reject_reparse_segments) as handle:
                        payload = handle.read(identity.size + 1)
                except NativePathRefused:
                    raise StageRefused("SOURCE_CHANGED_DURING_COPY", relative) from None
                if len(payload) != identity.size or hashlib.sha256(payload).hexdigest() != identity.digest:
                    raise StageRefused("SOURCE_CHANGED_DURING_COPY", relative)
            else:
                payload = source.read_bytes()
        except OSError as exc:
            raise StageRefused("SOURCE_UNREADABLE", f"{relative}: {exc}") from exc
        recheck = identify(scanned.root, relative, max_bytes=budget) if bounded else identify(scanned.root, relative)
        if not recheck.same_file(current) or recheck.links != 1:
            raise StageRefused("SOURCE_CHANGED_DURING_COPY", relative)
        target.write_bytes(payload)
        if hashlib.sha256(payload).hexdigest() != hashlib.sha256(target.read_bytes()).hexdigest():
            raise StageRefused("COPY_HASH_MISMATCH", relative)
        volume, index, links, reparse = _file_identity(target)
        if reparse or links != 1 or volume is None or index is None:
            raise StageRefused("STAGED_ENTRY_NOT_ORDINARY", f"{relative}: links={links} reparse={reparse}")
        copied.append({"relative": relative, "links": links, "file_index": index})
    return {"destination": str(destination), "files": copied}


# ======================================================================================
# AppContainer + Job Object
# ======================================================================================

_ATTR_SECURITY_CAPABILITIES = 0x00020009
_ATTR_HANDLE_LIST = 0x00020002
_EXTENDED_STARTUPINFO_PRESENT = 0x00080000
_CREATE_SUSPENDED = 0x00000004
_CREATE_NO_WINDOW = 0x08000000
_CREATE_UNICODE_ENVIRONMENT = 0x00000400
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
_STARTF_USESTDHANDLES = 0x00000100
_WAIT_TIMEOUT = 0x00000102
_HANDLE_FLAG_INHERIT = 0x1
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

if os.name == "nt":  # pragma: no cover - exercised by the Windows contract tests
    _userenv = ctypes.WinDLL("userenv", use_last_error=True)
    _advapi = ctypes.WinDLL("advapi32", use_last_error=True)

    class _SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", w.DWORD)]

    class _SECURITY_CAPABILITIES(ctypes.Structure):
        _fields_ = [
            ("AppContainerSid", ctypes.c_void_p),
            ("Capabilities", ctypes.POINTER(_SID_AND_ATTRIBUTES)),
            ("Reserved1", w.DWORD), ("Reserved2", w.DWORD),
        ]

    class _STARTUPINFOW(ctypes.Structure):
        _fields_ = [
            ("cb", w.DWORD), ("lpReserved", w.LPWSTR), ("lpDesktop", w.LPWSTR), ("lpTitle", w.LPWSTR),
            ("dwX", w.DWORD), ("dwY", w.DWORD), ("dwXSize", w.DWORD), ("dwYSize", w.DWORD),
            ("dwXCountChars", w.DWORD), ("dwYCountChars", w.DWORD), ("dwFillAttribute", w.DWORD),
            ("dwFlags", w.DWORD), ("wShowWindow", w.WORD), ("cbReserved2", w.WORD),
            ("lpReserved2", ctypes.c_void_p), ("hStdInput", w.HANDLE), ("hStdOutput", w.HANDLE),
            ("hStdError", w.HANDLE),
        ]

    class _STARTUPINFOEXW(ctypes.Structure):
        _fields_ = [("StartupInfo", _STARTUPINFOW), ("lpAttributeList", ctypes.c_void_p)]

    class _PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [("hProcess", w.HANDLE), ("hThread", w.HANDLE),
                    ("dwProcessId", w.DWORD), ("dwThreadId", w.DWORD)]

    class _BASIC(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", w.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", w.DWORD),
            ("Affinity", ctypes.c_size_t), ("PriorityClass", w.DWORD), ("SchedulingClass", w.DWORD),
        ]

    class _IO(ctypes.Structure):
        _fields_ = [(name, ctypes.c_ulonglong) for name in
                    ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                     "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class _EXT(ctypes.Structure):
        _fields_ = [
            ("Basic", _BASIC), ("Io", _IO), ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    def _declare() -> None:
        _userenv.CreateAppContainerProfile.argtypes = [
            w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, ctypes.POINTER(_SID_AND_ATTRIBUTES), w.DWORD,
            ctypes.POINTER(ctypes.c_void_p)]
        _userenv.CreateAppContainerProfile.restype = ctypes.c_long
        _userenv.DeriveAppContainerSidFromAppContainerName.argtypes = [w.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
        _userenv.DeriveAppContainerSidFromAppContainerName.restype = ctypes.c_long
        _userenv.DeleteAppContainerProfile.argtypes = [w.LPCWSTR]
        _userenv.DeleteAppContainerProfile.restype = ctypes.c_long
        _advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(w.LPWSTR)]
        _advapi.ConvertSidToStringSidW.restype = w.BOOL
        _advapi.FreeSid.argtypes = [ctypes.c_void_p]
        _advapi.FreeSid.restype = ctypes.c_void_p
        _kernel.LocalFree.argtypes = [ctypes.c_void_p]
        _kernel.CreateJobObjectW.argtypes = [w.LPVOID, w.LPCWSTR]
        _kernel.CreateJobObjectW.restype = w.HANDLE
        _kernel.SetInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD]
        _kernel.SetInformationJobObject.restype = w.BOOL
        _kernel.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
        _kernel.AssignProcessToJobObject.restype = w.BOOL
        _kernel.TerminateJobObject.argtypes = [w.HANDLE, w.UINT]
        _kernel.TerminateJobObject.restype = w.BOOL
        _kernel.InitializeProcThreadAttributeList.argtypes = [
            ctypes.c_void_p, w.DWORD, w.DWORD, ctypes.POINTER(ctypes.c_size_t)]
        _kernel.InitializeProcThreadAttributeList.restype = w.BOOL
        _kernel.UpdateProcThreadAttribute.argtypes = [
            ctypes.c_void_p, w.DWORD, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t)]
        _kernel.UpdateProcThreadAttribute.restype = w.BOOL
        _kernel.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
        _kernel.DeleteProcThreadAttributeList.restype = None
        _kernel.CreateProcessW.argtypes = [
            w.LPCWSTR, w.LPWSTR, w.LPVOID, w.LPVOID, w.BOOL, w.DWORD, w.LPVOID, w.LPCWSTR,
            ctypes.c_void_p, ctypes.POINTER(_PROCESS_INFORMATION)]
        _kernel.CreateProcessW.restype = w.BOOL
        _kernel.ResumeThread.argtypes = [w.HANDLE]
        _kernel.ResumeThread.restype = w.DWORD
        _kernel.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
        _kernel.WaitForSingleObject.restype = w.DWORD
        _kernel.GetExitCodeProcess.argtypes = [w.HANDLE, ctypes.POINTER(w.DWORD)]
        _kernel.GetExitCodeProcess.restype = w.BOOL
        _kernel.TerminateProcess.argtypes = [w.HANDLE, w.UINT]
        _kernel.TerminateProcess.restype = w.BOOL
        _kernel.SetHandleInformation.argtypes = [w.HANDLE, w.DWORD, w.DWORD]
        _kernel.SetHandleInformation.restype = w.BOOL

    _declare()


def _sid_text(sid) -> str | None:
    text = w.LPWSTR()
    if _advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)):
        value = text.value
        _kernel.LocalFree(text)
        return value
    return None


_PUBLISH_REFUSED = "MERGE_ATOMICITY_UNAVAILABLE"
SERVICE_MANAGED_PUBLISH = "service_managed"
LOCAL_OWNER_HANDLE_LOCK = "local_owner_handle_lock"
_PUBLISH_SERVICE_SID = re.compile(r"S-1-5-80(?:-[0-9]{1,10}){5}\Z")
_SYSTEM_SID = "S-1-5-18"
_ADMINISTRATORS_SID = "S-1-5-32-544"
_PUBLISH_MAINTAINERS = frozenset({_SYSTEM_SID, _ADMINISTRATORS_SID})
_TRUSTED_INSTALLER_SID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
_READ_CONTROL = 0x20000
_DELETE = 0x10000
_FILE_READ = 1
_GENERIC_WRITE = 0x40000000

if os.name == "nt":
    class _PublishTokenGroups(ctypes.Structure):
        _fields_ = [("Count", w.DWORD), ("Groups", _SID_AND_ATTRIBUTES * 1)]

    class _PublishSecurityAttributes(ctypes.Structure):
        _fields_ = [("Length", w.DWORD), ("Descriptor", ctypes.c_void_p), ("Inherit", w.BOOL)]

    class _PublishRename(ctypes.Structure):
        _fields_ = [("Flags", w.DWORD), ("RootDirectory", w.HANDLE), ("NameLength", w.DWORD),
                    ("Name", w.WCHAR * 1)]

    _advapi.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE)]
    _advapi.OpenThreadToken.argtypes = [w.HANDLE, w.DWORD, w.BOOL, ctypes.POINTER(w.HANDLE)]
    _advapi.GetTokenInformation.argtypes = [
        w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD, ctypes.POINTER(w.DWORD)]
    _advapi.GetSecurityInfo.argtypes = [
        w.HANDLE, ctypes.c_int, w.DWORD, ctypes.POINTER(w.LPVOID), w.LPVOID,
        ctypes.POINTER(w.LPVOID), w.LPVOID, ctypes.POINTER(w.LPVOID)]
    _advapi.GetSecurityInfo.restype = w.DWORD
    _advapi.GetSecurityDescriptorControl.argtypes = [
        w.LPVOID, ctypes.POINTER(w.WORD), ctypes.POINTER(w.DWORD)]
    _advapi.IsValidAcl.argtypes = [w.LPVOID]
    _advapi.GetAce.argtypes = [w.LPVOID, w.DWORD, ctypes.POINTER(w.LPVOID)]
    _advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        w.LPCWSTR, w.DWORD, ctypes.POINTER(w.LPVOID), ctypes.POINTER(w.DWORD)]
    _kernel.GetCurrentProcess.restype = w.HANDLE
    _kernel.GetCurrentThread.restype = w.HANDLE
    _kernel.GetDriveTypeW.argtypes = [w.LPCWSTR]
    _kernel.CreateDirectoryW.argtypes = [w.LPCWSTR, ctypes.POINTER(_PublishSecurityAttributes)]
    _kernel.CreateDirectoryW.restype = w.BOOL
    _kernel.GetFileType.argtypes = [w.HANDLE]
    _kernel.GetFinalPathNameByHandleW.argtypes = [w.HANDLE, w.LPWSTR, w.DWORD, w.DWORD]
    _kernel.GetFinalPathNameByHandleW.restype = w.DWORD
    _kernel.GetVolumeInformationByHandleW.argtypes = [
        w.HANDLE, w.LPWSTR, w.DWORD, ctypes.POINTER(w.DWORD), ctypes.POINTER(w.DWORD),
        ctypes.POINTER(w.DWORD), w.LPWSTR, w.DWORD]
    _kernel.SetFileInformationByHandle.argtypes = [w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD]
    _kernel.GetFileInformationByHandleEx.argtypes = [w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD]
    _kernel.ReadFile.argtypes = [w.HANDLE, w.LPVOID, w.DWORD, ctypes.POINTER(w.DWORD), w.LPVOID]
    _kernel.WriteFile.argtypes = [w.HANDLE, w.LPVOID, w.DWORD, ctypes.POINTER(w.DWORD), w.LPVOID]
    _kernel.FlushFileBuffers.argtypes = [w.HANDLE]


def _publish_fail(detail):
    raise CodingPublishRefused(_PUBLISH_REFUSED, detail)


@contextmanager
def _publisher_process_token():
    if os.name != "nt":
        _publish_fail("Windows publisher token required")
    token = w.HANDLE()
    if _advapi.OpenThreadToken(_kernel.GetCurrentThread(), 8, True, ctypes.byref(token)):
        _kernel.CloseHandle(token)
        _publish_fail("impersonating publisher thread")
    if ctypes.get_last_error() != 1008 or not _advapi.OpenProcessToken(
            _kernel.GetCurrentProcess(), 8, ctypes.byref(token)):
        _publish_fail("publisher token unavailable")

    def info(kind):
        length = w.DWORD()
        _advapi.GetTokenInformation(token, kind, None, 0, ctypes.byref(length))
        if not 0 < length.value <= 65536:
            _publish_fail("publisher token information unavailable")
        buffer = ctypes.create_string_buffer(length.value)
        if not _advapi.GetTokenInformation(token, kind, buffer, len(buffer), ctypes.byref(length)):
            _publish_fail("publisher token information unavailable")
        return buffer

    try:
        if w.DWORD.from_buffer(info(29)).value:
            _publish_fail("publisher token is AppContainer")
        user_data, owner_data = info(1), info(4)
        user = _sid_text(_SID_AND_ATTRIBUTES.from_buffer(user_data).Sid)
        owner = _sid_text(ctypes.c_void_p.from_buffer(owner_data))
        if not user or not owner:
            _publish_fail("publisher token identity unavailable")
        yield user, owner, info
    finally:
        _kernel.CloseHandle(token)


def _publisher_token(publisher_sid):
    """Only a provisioned service principal, proven against the actual token."""
    if os.name != "nt" or not isinstance(publisher_sid, str) or not _PUBLISH_SERVICE_SID.fullmatch(publisher_sid):
        _publish_fail("dedicated Windows publisher service SID required")
    with _publisher_process_token() as (user, owner, info):
        if owner not in _PUBLISH_MAINTAINERS | {publisher_sid}:
            _publish_fail("untrusted publisher token owner")
        if user == publisher_sid:
            return
        groups_data = info(2)
        count = w.DWORD.from_buffer(groups_data).value
        offset = _PublishTokenGroups.Groups.offset
        if offset + count * ctypes.sizeof(_SID_AND_ATTRIBUTES) > len(groups_data):
            _publish_fail("malformed publisher token groups")
        groups = (_SID_AND_ATTRIBUTES * count).from_buffer(groups_data, offset)
        if user != _SYSTEM_SID or not any(
                group.Attributes & 4 and not group.Attributes & 0x10
                and _sid_text(group.Sid) == publisher_sid for group in groups):
            _publish_fail("dedicated publisher service SID missing from token")


def _local_publisher_token(publisher_sid):
    if publisher_sid is not None:
        _publish_fail("local publisher identity must come from the Host token")
    with _publisher_process_token() as (user, owner, _):
        if owner not in _PUBLISH_MAINTAINERS | {user}:
            _publish_fail("untrusted local publisher token owner")
        return user


def _publisher_acl(handle, publisher_sid, *, managed, anchor=False, protected=False, owner_only=False):
    owner = w.LPVOID()
    acl = w.LPVOID()
    descriptor = w.LPVOID()
    error = _advapi.GetSecurityInfo(handle, 1, 1 if owner_only else 5, ctypes.byref(owner), None, ctypes.byref(acl),
                                    None, ctypes.byref(descriptor))
    if error:
        _publish_fail("publisher ACL unavailable")
    try:
        trusted = _PUBLISH_MAINTAINERS | {publisher_sid}
        if owner_only:
            if _sid_text(owner) not in trusted:
                _publish_fail("publisher object owner is untrusted")
            return
        if not managed:
            trusted |= {_TRUSTED_INSTALLER_SID}
        flags, revision = w.WORD(), w.DWORD()
        if (_sid_text(owner) not in trusted or not acl or not _advapi.IsValidAcl(acl)
                or not _advapi.GetSecurityDescriptorControl(descriptor, ctypes.byref(flags),
                                                              ctypes.byref(revision))
                or (protected and not flags.value & 0x1000)):
            _publish_fail("publisher ACL owner or inheritance is untrusted")
        # ACEs that grant add-file/subdirectory are allowed on ancestors only. The pin
        # protects the existing directory name and the ACL must forbid changing its metadata.
        unsafe_ancestor = 0x010D0150 | 0x50000000
        if anchor:
            unsafe_ancestor &= ~_DELETE  # the fixed volume root has no removable parent
        count = w.WORD.from_address(acl.value + 4).value
        publisher_grant = False
        for index in range(count):
            ace = w.LPVOID()
            if not _advapi.GetAce(acl, index, ctypes.byref(ace)):
                _publish_fail("publisher ACL ACE unavailable")
            kind, flags, _, _ = ctypes.string_at(ace, 4)
            size = w.WORD.from_address(ace.value + 2).value
            if kind not in (0, 1) or size < 16:
                _publish_fail("unsupported publisher ACL ACE")
            if kind == 1:
                continue
            sid = _sid_text(ace.value + 8)
            mask = w.DWORD.from_address(ace.value + 4).value
            if sid == publisher_sid and not flags & 8:
                publisher_grant |= bool(mask & (0x10000000 | _DELETE | 2))
            if sid not in trusted and (managed or (not flags & 8 and mask & unsafe_ancestor)):
                _publish_fail("another ordinary principal has namespace authority")
        if managed and not publisher_grant:
            _publish_fail("managed namespace lacks a publisher ACL grant")
    finally:
        _kernel.LocalFree(descriptor)


class _CodingPublishNamespace:
    def __init__(self, workspace, publisher_sid, stack, *, managed_anchor=None,
                 publish_mode=SERVICE_MANAGED_PUBLISH):
        self.workspace = workspace
        self.publisher_sid = publisher_sid
        self.publish_isolation_mode = publish_mode
        self.stack = stack
        self.managed_anchor = self._path(managed_anchor) if managed_anchor is not None else None
        if self.managed_anchor is not None and (
                self.managed_anchor.parent == self.managed_anchor
                or not workspace.is_relative_to(self.managed_anchor)):
            _publish_fail("publisher workspace must be under the protected anchor")
        self.directories = {}
        self.identity = self.pin_directory(workspace)

    @staticmethod
    def _path(raw):
        path = Path(raw)
        if (not path.is_absolute() or not re.fullmatch(r"[A-Za-z]:", path.drive)
                or str(path) != os.path.abspath(path)
                or any(part.endswith((".", " ")) or ":" in part for part in path.parts[1:])):
            _publish_fail("expected canonical local Windows path")
        return path

    def _check_handle(self, handle, path, *, directory, managed, anchor=False, protected=False, private=False):
        info = _BY_HANDLE_FILE_INFORMATION()
        if (_kernel.GetFileType(handle) != 1 or not _kernel.GetFileInformationByHandle(handle, ctypes.byref(info))
                or info.dwFileAttributes & REPARSE_POINT
                or bool(info.dwFileAttributes & stat.FILE_ATTRIBUTE_DIRECTORY) != directory
                or (not directory and info.nNumberOfLinks != 1)):
            _publish_fail("publisher namespace object is nonregular, linked, or unverifiable")
        final = ctypes.create_unicode_buffer(32768)
        length = _kernel.GetFinalPathNameByHandleW(handle, final, len(final), 0)
        if not 0 < length < len(final) or final.value.casefold() != ("\\\\?\\" + str(path)).casefold():
            _publish_fail("publisher namespace object is aliased")
        if self.publish_isolation_mode == SERVICE_MANAGED_PUBLISH or private:
            _publisher_acl(handle, self.publisher_sid, managed=managed, anchor=anchor, protected=protected)
        elif managed:
            _publisher_acl(handle, self.publisher_sid, managed=True, owner_only=True)
        if directory:
            case_flags = w.DWORD()
            if (not _kernel.GetFileInformationByHandleEx(handle, 23, ctypes.byref(case_flags), 4)
                    or case_flags.value):
                _publish_fail("publisher directory case semantics are unsupported")
        else:
            # FileStreamInfo (7). Only a single unnamed data stream is supported.
            streams = ctypes.create_string_buffer(8192)
            if not _kernel.GetFileInformationByHandleEx(handle, 7, streams, len(streams)):
                _publish_fail("publisher file stream information unavailable")
            next_entry = w.DWORD.from_buffer(streams).value
            name_size = w.DWORD.from_buffer(streams, 4).value
            if next_entry or name_size != 14 or streams.raw[24:24 + name_size] != "::$DATA".encode("utf-16-le"):
                _publish_fail("publisher file has unsupported data streams")
        index = (int(info.nFileIndexHigh) << 32) | int(info.nFileIndexLow)
        if not index:
            _publish_fail("publisher file identity unavailable")
        return int(info.dwVolumeSerialNumber), index

    def pin_directory(self, raw, *, state_root=None, private_state=True):
        path = self._path(raw)
        managed_root = self.managed_anchor or (self.workspace if state_root is None else state_root)
        if (self.publish_isolation_mode == LOCAL_OWNER_HANDLE_LOCK and state_root is not None
                and not path.is_relative_to(managed_root)):
            managed_root = state_root
        if not path.is_relative_to(managed_root):
            _publish_fail("publisher state must be under the protected anchor")
        for directory in (*reversed(path.parents), path):
            if directory in self.directories:
                continue
            anchor = directory.parent == directory
            managed = directory.is_relative_to(managed_root)
            handle = _kernel.CreateFileW(
                str(directory), _GENERIC_READ | _READ_CONTROL, _HOLD_SHARE, None, _OPEN_EXISTING,
                _FILE_FLAG_OPEN_REPARSE_POINT | _FILE_FLAG_BACKUP_SEMANTICS, None)
            if not handle or handle == _INVALID_HANDLE_VALUE:
                _publish_fail("publisher directory pin unavailable")
            self.stack.callback(_kernel.CloseHandle, handle)
            local_private = (self.publish_isolation_mode == LOCAL_OWNER_HANDLE_LOCK and private_state
                             and directory == state_root)
            identity = self._check_handle(handle, directory, directory=True, managed=managed,
                                          anchor=anchor, protected=directory == managed_root or local_private,
                                          private=local_private)
            if anchor:
                fs = ctypes.create_unicode_buffer(64)
                if (_kernel.GetDriveTypeW(str(directory)) != 3 or not
                        _kernel.GetVolumeInformationByHandleW(handle, None, 0, None, None, None, fs, len(fs))
                        or fs.value != "NTFS"):
                    _publish_fail("managed root requires a fixed NTFS volume")
            elif self.directories[directory.parent][0] != identity[0]:
                _publish_fail("publisher namespace crossed volume")
            if managed:
                # NTFS opens the destination parent for add-file access during rename.
                # The lasting pin therefore shares WRITE. First check existing write
                # handles with an incompatible share mode under the verified ACL.
                drain = _kernel.CreateFileW(
                    str(directory), _GENERIC_READ, _FILE_READ, None, _OPEN_EXISTING,
                    _FILE_FLAG_OPEN_REPARSE_POINT | _FILE_FLAG_BACKUP_SEMANTICS, None)
                if not drain or drain == _INVALID_HANDLE_VALUE:
                    _publish_fail("managed directory has conflicting write handles")
                _kernel.CloseHandle(drain)
            self.directories[directory] = identity
        return self.directories[path]

    @contextmanager
    def open_file(self, path, *, missing=False, private=False):
        """Acquire read/delete access without sharing write/delete for the whole operation."""
        if path.parent not in self.directories:
            _publish_fail("unheld publisher file parent")
        handle = _kernel.CreateFileW(
            str(path), _GENERIC_READ | _READ_CONTROL | _DELETE, _FILE_READ, None, _OPEN_EXISTING,
            _FILE_FLAG_OPEN_REPARSE_POINT | _FILE_FLAG_BACKUP_SEMANTICS, None)
        if not handle or handle == _INVALID_HANDLE_VALUE:
            if missing and ctypes.get_last_error() == 2:
                yield None
                return
            _publish_fail("publisher target has conflicting handles or is unavailable")
        try:
            identity = self._check_handle(handle, path, directory=False, managed=True,
                                          private=private, protected=private)
            if identity[0] != self.directories[path.parent][0]:
                _publish_fail("publisher target crossed volume")
            yield handle, identity
        finally:
            _kernel.CloseHandle(handle)

    @contextmanager
    def _private_security(self, *, directory=False):
        descriptor = w.LPVOID()
        inherit = "OICI" if directory else ""
        sddl = f"D:P(A;{inherit};FA;;;SY)(A;{inherit};FA;;;BA)(A;{inherit};FA;;;{self.publisher_sid})"
        if not _advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, 1, ctypes.byref(descriptor), None):
            _publish_fail("publisher storage security descriptor unavailable")
        try:
            attrs = _PublishSecurityAttributes(ctypes.sizeof(_PublishSecurityAttributes), descriptor, False)
            yield attrs
        finally:
            _kernel.LocalFree(descriptor)

    @contextmanager
    def private_file(self, path, *, open_always=False):
        """Create a no-share, non-inherited-in-handle file with an explicit private DACL."""
        if path.parent not in self.directories:
            _publish_fail("unheld publisher storage parent")
        with self._private_security() as attrs:
            handle = _kernel.CreateFileW(
                str(path), _GENERIC_READ | _GENERIC_WRITE, 0, ctypes.byref(attrs), 4 if open_always else 1,
                _FILE_FLAG_OPEN_REPARSE_POINT, None)
        if not handle or handle == _INVALID_HANDLE_VALUE:
            _publish_fail("publisher storage lease or exclusive creation failed")
        try:
            identity = self._check_handle(handle, path, directory=False, managed=True, protected=True, private=True)
            if identity[0] != self.directories[path.parent][0]:
                _publish_fail("publisher storage crossed volume")
            yield handle
        finally:
            _kernel.CloseHandle(handle)

    def state_path(self, state_dir):
        state = self._path(state_dir)
        if (state.drive.casefold() != self.workspace.drive.casefold()
                or state.is_relative_to(self.workspace) or self.workspace.is_relative_to(state)):
            _publish_fail("expected separate local publisher state root")
        return state

    def provision_state(self, state_dir):
        state = self.state_path(state_dir)
        self.pin_directory(state.parent, state_root=state.parent, private_state=False)
        with self._private_security(directory=True) as attrs:
            if not _kernel.CreateDirectoryW(str(state), ctypes.byref(attrs)) and ctypes.get_last_error() != 183:
                _publish_fail("local publisher state provisioning failed")
        self.pin_directory(state, state_root=state)

    @staticmethod
    def read_file(handle, limit):
        result = bytearray()
        block = ctypes.create_string_buffer(65536)
        count = w.DWORD()
        while len(result) <= limit:
            amount = min(len(block), limit + 1 - len(result))
            if not _kernel.ReadFile(handle, block, amount, ctypes.byref(count), None):
                raise ctypes.WinError(ctypes.get_last_error())
            if not count.value:
                break
            result.extend(block.raw[:count.value])
        return bytes(result)

    @staticmethod
    def write_file(handle, data):
        buffer = ctypes.create_string_buffer(data)
        written = w.DWORD()
        if (data and (not _kernel.WriteFile(handle, buffer, len(data), ctypes.byref(written), None)
                      or written.value != len(data))) or not _kernel.FlushFileBuffers(handle):
            raise ctypes.WinError(ctypes.get_last_error())

    def move_file(self, handle, destination):
        """Rename the specific held source entity. Its destination must be absent."""
        if destination.parent not in self.directories:
            _publish_fail("unheld publisher destination parent")
        encoded = str(destination).encode("utf-16-le")
        offset = _PublishRename.Name.offset
        data = ctypes.create_string_buffer(max(ctypes.sizeof(_PublishRename), offset + len(encoded) + 2))
        info = _PublishRename.from_buffer(data)
        info.NameLength = len(encoded)
        ctypes.memmove(ctypes.addressof(data) + offset, encoded, len(encoded))
        if not _kernel.SetFileInformationByHandle(handle, 3, data, len(data)):
            raise ctypes.WinError(ctypes.get_last_error())


@contextmanager
def coding_publish_guard(workspace: Path, publisher_sid: str | None = None, *, managed_anchor=None,
                         publish_mode=SERVICE_MANAGED_PUBLISH):
    """Pin a namespace under the explicitly selected publication boundary.

    Service-managed roots must be private from creation. Local ownership and
    handle locks assume trusted same-user writers and a private WAL state root.
    """
    if publish_mode == SERVICE_MANAGED_PUBLISH:
        _publisher_token(publisher_sid)
    elif publish_mode == LOCAL_OWNER_HANDLE_LOCK:
        publisher_sid = _local_publisher_token(publisher_sid)
    else:
        _publish_fail("unsupported publisher isolation mode")
    with ExitStack() as stack:
        path = _CodingPublishNamespace._path(workspace)
        if path.parent == path:
            _publish_fail("the volume root cannot be the managed workspace")
        yield _CodingPublishNamespace(path, publisher_sid, stack, managed_anchor=managed_anchor,
                                      publish_mode=publish_mode)


def provision_local_coding_publish_state(workspace: Path, state_dir: Path, *, managed_anchor=None):
    """Create an absent private state directory or verify an already provisioned one."""
    with coding_publish_guard(workspace, managed_anchor=managed_anchor, publish_mode=LOCAL_OWNER_HANDLE_LOCK) as guard:
        guard.provision_state(state_dir)


def _ensure_profile(prefix: str) -> tuple[ctypes.c_void_p, str, str]:
    """A unique profile per invocation; never a fixed name two runs could share."""
    name = f"{prefix}-{uuid.uuid4().hex[:10]}"
    sid = ctypes.c_void_p()
    hr = _userenv.CreateAppContainerProfile(name, name, "Zonghe G03.4 worker", None, 0,
                                           ctypes.byref(sid)) & 0xFFFFFFFF
    if hr == 0x800700B7:  # already exists: derive instead of failing a collision-free name
        hr = _userenv.DeriveAppContainerSidFromAppContainerName(name, ctypes.byref(sid)) & 0xFFFFFFFF
    if hr != 0:
        raise IsolationUnavailable("ISOLATION_PROFILE_UNAVAILABLE", f"0x{hr:08x}")
    text = _sid_text(sid)
    if not text:
        _userenv.DeleteAppContainerProfile(name)
        raise IsolationUnavailable("ISOLATION_PROFILE_UNAVAILABLE", "SID could not be rendered")
    return sid, text, name


def check_isolation_ready(policy: dict, supply_manifest: dict) -> None:
    """Preflight trusted G03 supply and Windows facilities without launching project code."""
    from .native_paths import NativePathRefused, reject_reparse_segments

    _windows_only()
    if not isinstance(policy, dict) or not supply_manifest or policy.get("writable_subdir", "results") != "results":
        raise IsolationUnavailable("AUTONOMY_ISOLATION_UNAVAILABLE")
    try:
        interpreter = Path(policy["interpreter_path"])
        staging = Path(policy["staging_root"])
        reject_reparse_segments(interpreter)
        reject_reparse_segments(staging)
    except (KeyError, TypeError, NativePathRefused):
        raise IsolationUnavailable("AUTONOMY_ISOLATION_UNAVAILABLE") from None
    if (not interpreter.is_absolute() or interpreter.name != "python.exe"
            or not staging.is_absolute() or not staging.is_dir()
            or not os.access(staging, os.W_OK)):
        raise IsolationUnavailable("AUTONOMY_ISOLATION_UNAVAILABLE")
    entries = dict(supply_manifest)
    if entries.pop("python.exe", policy.get("interpreter_sha256")) != policy.get("interpreter_sha256"):
        raise IsolationUnavailable("ISOLATION_SUPPLY_MANIFEST_CHANGED")
    SupplyManifest(policy.get("interpreter_sha256"), entries, str(interpreter.parent), closed=True).verify("preflight")
    sid, _, profile = _ensure_profile("zonghe-autonomy-probe")
    job = None
    try:
        job = _kernel.CreateJobObjectW(None, None)
        info = _EXT()
        info.Basic.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not job or not _kernel.SetInformationJobObject(
            job, _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS, ctypes.byref(info), ctypes.sizeof(info)
        ):
            raise IsolationUnavailable("ISOLATION_JOB_REQUIRED_UNAVAILABLE")
    finally:
        if job:
            _kernel.CloseHandle(job)
        _advapi.FreeSid(sid)
        if _userenv.DeleteAppContainerProfile(profile) != 0:
            raise IsolationUnavailable("ISOLATION_PROFILE_RECLAIM_UNKNOWN")


def _core_launch_deadline(receipt: Mapping[str, object], deadline: float) -> float:
    value = receipt.get("expires_at")
    try:
        if not isinstance(value, str) or not value.endswith("Z"):
            raise ValueError
        expires = datetime.fromisoformat(value)
    except ValueError:
        raise IsolationUnavailable("ISOLATION_DEADLINE_UNPROVEN") from None
    remaining = (expires - datetime.now(timezone.utc)).total_seconds()
    if remaining <= 0:
        raise IsolationUnavailable("ISOLATION_DEADLINE_EXCEEDED")
    return min(deadline, time.monotonic() + remaining)


def _icacls(*arguments: str) -> int:
    completed = subprocess.run(["icacls", *arguments], capture_output=True, text=True,
                               encoding="utf-8", errors="replace")
    return completed.returncode


@dataclass
class IsolatedRun:
    """What actually happened. Every field is measured, never asserted.

    `process_id` is the container child's own PID from `PROCESS_INFORMATION`; `staged_cwd` is the
    directory it ran in (the copy), not the workspace it was copied from; `survivors` is the job's
    process list read *after* termination, so `reclaimed` is a measurement rather than a literal.
    """

    exit_code: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool
    cancelled: bool
    staging: Path | None
    changes: list[dict]
    process_id: int
    staged_cwd: str
    reclaimed: bool
    survivors: int
    output_truncated: bool
    receipt: dict
    #: Safe host-generated error code after execution began; not a no-start refusal.
    execution_error: str = ""


class ProcessIsolation:
    """Windows process containment for Host-reviewed launches."""

    def __init__(self, config: IsolationConfig) -> None:
        if not config.enabled:
            raise IsolationUnavailable("ISOLATION_DISABLED")
        _windows_only()
        if config.runtime_root is None:
            raise IsolationUnavailable("ISOLATION_RUNTIME_REQUIRED")
        self.config = config
        self.runtime_root = Path(config.runtime_root)

    # -- process ------------------------------------------------------------
    def _launch(self, sid, argv: list[str], cwd: Path, stdout_path: Path, stderr_path: Path,
                 identity_fd: int | None = None, *, bounded_capture: bool = False,
                 stdin_fd: int | None = None, explicit_environment=None):
        """Suspended child, job assigned, stdio redirected to host-created files. **Not resumed.**

        Resuming is the caller's last step, after it has re-verified the staging tree with the
        child already existing but not yet running. The thread stays suspended across that check,
        so a swap that lands in the window is refused rather than executed.
        """
        _windows_only()
        import msvcrt

        security = _SECURITY_CAPABILITIES(AppContainerSid=sid, Capabilities=None, Reserved1=0, Reserved2=0)
        si = _STARTUPINFOEXW()
        si.StartupInfo.cb = ctypes.sizeof(si)
        descriptors: list[int] = []
        capture_readers: list[int] = []
        inheritable: list[int] = []
        attribute_list_ready = False
        pi = _PROCESS_INFORMATION()
        job = None
        created = False
        try:
            size = ctypes.c_size_t(0)
            _kernel.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(size))
            if not size.value:
                raise IsolationUnavailable("ISOLATION_ATTRLIST_FAILED", "size")
            buffer = ctypes.create_string_buffer(size.value)
            si.lpAttributeList = ctypes.cast(buffer, ctypes.c_void_p)
            if not _kernel.InitializeProcThreadAttributeList(si.lpAttributeList, 2, 0, ctypes.byref(size)):
                raise IsolationUnavailable("ISOLATION_ATTRLIST_FAILED", "initialize")
            attribute_list_ready = True
            if not _kernel.UpdateProcThreadAttribute(
                si.lpAttributeList, 0, _ATTR_SECURITY_CAPABILITIES,
                ctypes.byref(security), ctypes.sizeof(security), None, None,
            ):
                raise IsolationUnavailable("ISOLATION_ATTRLIST_FAILED", "security capabilities")
            # Retain host descriptors for safe readback; only these two capture handles and
            # an explicit NUL stdin may cross the boundary. A host inheritable sentinel must not.
            for path in (stdout_path, stderr_path):
                if bounded_capture:
                    reader, writer = os.pipe()
                    capture_readers.append(reader)
                    descriptors.append(writer)
                else:
                    descriptors.append(os.open(path, os.O_RDWR | os.O_CREAT | os.O_TRUNC))
            descriptors.append(os.open(os.devnull, os.O_RDONLY) if stdin_fd is None else os.dup(stdin_fd))
            handles = [msvcrt.get_osfhandle(fd) for fd in descriptors]
            if identity_fd is not None:  # slice A: one extra READ-ONLY handle, IN only
                handles.append(msvcrt.get_osfhandle(identity_fd))
            for handle in handles:
                if handle in (0, -1, _INVALID_HANDLE_VALUE) or not _kernel.SetHandleInformation(
                    handle, _HANDLE_FLAG_INHERIT, _HANDLE_FLAG_INHERIT,
                ):
                    raise IsolationUnavailable("ISOLATION_STDIO_HANDLE_FAILED", "set inheritable")
                inheritable.append(handle)
            handle_list = (w.HANDLE * len(handles))(*handles)
            if not _kernel.UpdateProcThreadAttribute(
                si.lpAttributeList, 0, _ATTR_HANDLE_LIST, ctypes.byref(handle_list),
                ctypes.sizeof(handle_list), None, None,
            ):
                raise IsolationUnavailable("ISOLATION_ATTRLIST_FAILED", "handle list")
            si.StartupInfo.dwFlags |= _STARTF_USESTDHANDLES
            si.StartupInfo.hStdOutput, si.StartupInfo.hStdError, si.StartupInfo.hStdInput = handles[:3]
            buf = ctypes.create_unicode_buffer(subprocess.list2cmdline(argv))
            environment = explicit_environment if explicit_environment is not None else _environment_block(
                stdout_path.parent.parent,
                identity_handle=int(handles[3]) if identity_fd is not None else None,
                disable_pytest_plugins=bounded_capture)
            created = bool(_kernel.CreateProcessW(
                argv[0] if explicit_environment is not None else None, buf, None, None, True,
                _EXTENDED_STARTUPINFO_PRESENT | _CREATE_SUSPENDED | _CREATE_NO_WINDOW
                | _CREATE_UNICODE_ENVIRONMENT,
                ctypes.cast(environment, ctypes.c_void_p), str(cwd),
                ctypes.byref(si), ctypes.byref(pi),
            ))
            if not created:
                raise IsolationUnavailable("ISOLATION_CREATEPROCESS_FAILED", f"err={ctypes.get_last_error()}")
            # Stop advertising the parent's handles for inheritance as soon as launch completes.
            for handle in inheritable:
                if not _kernel.SetHandleInformation(handle, _HANDLE_FLAG_INHERIT, 0):
                    raise IsolationUnavailable("ISOLATION_STDIO_HANDLE_FAILED", "clear inheritable")
            inheritable.clear()
            job = _kernel.CreateJobObjectW(None, None)
            info = _EXT()
            info.Basic.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if not job or not _kernel.SetInformationJobObject(
                job, _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS, ctypes.byref(info), ctypes.sizeof(info),
            ) or not _kernel.AssignProcessToJobObject(job, pi.hProcess):
                raise IsolationUnavailable("ISOLATION_JOB_REQUIRED_UNAVAILABLE")
            os.close(descriptors.pop())  # NUL is needed only during child creation.
            if bounded_capture:
                out_fd, err_fd = capture_readers
                capture_readers.clear()
                return pi, job, out_fd, err_fd
            out_fd, err_fd = descriptors
            descriptors.clear()  # ownership of the two readback descriptors passes to run().
            return pi, job, out_fd, err_fd
        except BaseException:
            if created:
                # The thread has never resumed, including a failed job assignment.
                _kernel.TerminateProcess(pi.hProcess, 1)
                _kernel.WaitForSingleObject(pi.hProcess, 5000)
                _kernel.CloseHandle(pi.hThread)
                _kernel.CloseHandle(pi.hProcess)
            if job:
                _kernel.CloseHandle(job)
            raise
        finally:
            for handle in inheritable:
                _kernel.SetHandleInformation(handle, _HANDLE_FLAG_INHERIT, 0)
            for fd in descriptors:
                os.close(fd)
            for fd in capture_readers:
                os.close(fd)
            if identity_fd is not None:
                os.close(identity_fd)
                identity_fd = None
            if attribute_list_ready:
                _kernel.DeleteProcThreadAttributeList(si.lpAttributeList)

    def _resume(self, pi) -> None:
        """The last step before a suspended child is allowed to run."""
        if _kernel.ResumeThread(pi.hThread) == 0xFFFFFFFF:
            raise IsolationUnavailable("ISOLATION_RESUME_FAILED")

    def _wait(self, pi, job, timeout_s: int, cancel: "threading.Event | None", *,
              absolute_deadline: float | None = None, limits=None) -> tuple[int | None, bool, bool]:
        """Wait bounded; a cancel request terminates the job the same way a timeout does."""
        deadline = time.monotonic() + timeout_s
        if absolute_deadline is not None:
            deadline = min(deadline, absolute_deadline)
        timed_out = cancelled = False
        while True:
            timeout_ms = (min(250, max(0, int((deadline - time.monotonic()) * 1000)))
                          if absolute_deadline is not None else 250)
            status = _kernel.WaitForSingleObject(pi.hProcess, timeout_ms)
            if status != _WAIT_TIMEOUT:
                break
            if limits is not None and (reason := limits()):
                _kernel.TerminateJobObject(job, 1)
                raise IsolationUnavailable(reason)
            if cancel is not None and cancel.is_set():
                cancelled = True
                break
            if time.monotonic() >= deadline:
                timed_out = True
                break
        if timed_out or cancelled:
            _kernel.TerminateJobObject(job, 1)
            _kernel.WaitForSingleObject(pi.hProcess, 5000)
        code = w.DWORD()
        _kernel.GetExitCodeProcess(pi.hProcess, ctypes.byref(code))
        return (None if (timed_out or cancelled) else int(code.value)), timed_out, cancelled

    def _survivors(self, job) -> int:
        """How many processes the job still owns, read from the job itself.

        Class 1 (accounting) reports only totals; class 3 lists the process ids, which is the
        measurement that makes `reclaimed` a fact rather than a literal. Window B had this defect.
        """
        buffer = (ctypes.c_byte * (8 + 8 * 512))()
        returned = w.DWORD()
        if not _kernel.QueryInformationJobObject(
            job, _JOB_OBJECT_BASIC_PROCESS_ID_LIST_CLASS, buffer, ctypes.sizeof(buffer),
            ctypes.byref(returned),
        ):
            return -1  # unknown, and the caller must not read that as zero
        in_list = ctypes.cast(buffer, ctypes.POINTER(w.DWORD))[1]
        return int(in_list)

    def _close(self, pi, job) -> int:
        """Attempt bounded reclamation; zero proves empty, while -1 remains unknown.

        Ownership handles close after the finite attempt, even if a measurement raises. Input
        pins remain until this attempt ends; OS failure does not create an unlimited pin promise.
        """
        try:
            _kernel.TerminateJobObject(job, 1)  # descendants the Runtime never saw are included
            _kernel.WaitForSingleObject(pi.hProcess, 5000)
            deadline = time.monotonic() + 5.0
            survivors = self._survivors(job)
            while survivors != 0 and time.monotonic() < deadline:
                time.sleep(0.01)
                survivors = self._survivors(job)
            return survivors
        finally:
            _kernel.CloseHandle(job)
            _kernel.CloseHandle(pi.hThread)
            _kernel.CloseHandle(pi.hProcess)

    def launch_extension(self, *, argv, cwd, package_root, package_files, supply,
                         piped_input=False, environment=None, deadline=None, may_resume=None):
        """Launch exact admitted bytes with no workspace grant and one private result root."""
        from .native_paths import NativePathRefused, reject_reparse_segments

        def checked(path):
            path = Path(path)
            if not path.is_absolute() or reject_reparse_segments(path) != path:
                raise IsolationUnavailable("EXTENSION_ISOLATION_PATH_REFUSED")
            resolved = path.resolve(strict=True)
            if _kernel.GetDriveTypeW(resolved.anchor) != 3:  # DRIVE_FIXED
                raise IsolationUnavailable("EXTENSION_ISOLATION_PATH_REFUSED")
            return resolved

        with ExitStack() as cleanup:
            try:
                cwd, root = checked(cwd), checked(package_root)
                interpreter, parent = checked(argv[0]), checked(self.config.staging_parent)
                runtime = checked(supply.root)
                for protected in self.config.extension_protected_roots:
                    protected = checked(protected)
                    if any(path.is_relative_to(protected) or protected.is_relative_to(path)
                           for path in (root, runtime, parent)):
                        raise IsolationUnavailable("EXTENSION_WORKSPACE_OVERLAP")
                if (not supply.closed or runtime != self.runtime_root.resolve()
                        or interpreter != runtime / "python.exe" or not cwd.is_relative_to(root)
                        or root.is_relative_to(runtime) or runtime.is_relative_to(root)
                        or parent.is_relative_to(root) or parent.is_relative_to(runtime)
                        or any(_is_result_entry(name) for name in supply.entries)):
                    raise IsolationUnavailable("EXTENSION_ISOLATION_LAYOUT_REFUSED")
                # A pinned leaf cannot protect a grant by name if its parent is movable.
                ancestors = dict.fromkeys(
                    path for leaf in (root, runtime, parent) for path in reversed(leaf.parents)
                    if path.name)
                ancestors[parent] = None
                for path in ancestors:
                    identity = identify(path.parent, path.name)
                    if not identity.is_dir or identity.reparse:
                        raise IsolationUnavailable("EXTENSION_ISOLATION_PATH_REFUSED")
                    for handle in _hold_directories(path, ScanResult(path, identity)):
                        cleanup.callback(_kernel.CloseHandle, handle)
                supply_files = {"python.exe": supply.python_exe_sha256, **supply.entries}
                original = _scan_extension_inputs(root, package_files, deadline)
                runtime_tree = _scan_extension_inputs(runtime, supply_files, deadline)
                for tree in (original, runtime_tree):
                    for handle in _hold_directories(tree.root, tree, plain_streams=True):
                        cleanup.callback(_kernel.CloseHandle, handle)
                scratch = parent / ("g19-" + uuid.uuid4().hex)
                scratch.mkdir()
                cleanup.callback(_remove_extension_scratch, scratch, parent)
                for handle in _hold_directories(scratch, ScanResult(scratch, identify(parent, scratch.name))):
                    cleanup.callback(_kernel.CloseHandle, handle)
                sid, sid_text, profile = _ensure_profile("zonghe-g19")
                cleanup.callback(_advapi.FreeSid, sid)
                cleanup.callback(_delete_extension_profile, profile)
                for path, rights in ((root, "RX"), (runtime, "RX"), (scratch, "M")):
                    cleanup.callback(_remove_extension_grant, path, sid_text)
                    remaining = deadline - time.monotonic() if deadline is not None else 3
                    if remaining <= 0 or _extension_acl(str(path), "/grant", f"*{sid_text}:(OI)(CI){rights}",
                                                       timeout=min(remaining, 3)):
                        raise IsolationUnavailable("EXTENSION_ISOLATION_ACL_REFUSED")
                if deadline is not None and time.monotonic() >= deadline:
                    raise IsolationUnavailable("ISOLATION_DEADLINE_EXCEEDED")
                with ExitStack() as pipes:
                    read_input = None
                    if piped_input:
                        read_input, write_input = os.pipe()
                        pipes.callback(os.close, read_input)
                        stdin = os.fdopen(write_input, "wb")
                        cleanup.callback(stdin.close)
                    else:
                        stdin = None
                    pi, job, stdout_fd, stderr_fd = self._launch(
                        sid, argv, cwd, scratch / "stdout", scratch / "stderr", bounded_capture=True,
                        stdin_fd=read_input, explicit_environment=_extension_environment(scratch, environment))
                with ExitStack() as process:
                    process.callback(self._close, pi, job)
                    stdout = os.fdopen(stdout_fd, "rb")
                    stderr = os.fdopen(stderr_fd, "rb")
                    cleanup.callback(stdout.close)
                    cleanup.callback(stderr.close)
                    suspended = _scan_extension_inputs(root, package_files, deadline)
                    if (not suspended.root_identity.same_file(original.root_identity)
                            or suspended.entries != original.entries):
                        raise IsolationUnavailable("EXTENSION_PACKAGE_CHANGED")
                    suspended_runtime = _scan_extension_inputs(runtime, supply_files, deadline)
                    if (not suspended_runtime.root_identity.same_file(runtime_tree.root_identity)
                            or suspended_runtime.entries != runtime_tree.entries):
                        raise IsolationUnavailable("EXTENSION_SUPPLY_CHANGED")
                    if deadline is not None and time.monotonic() >= deadline:
                        raise IsolationUnavailable("ISOLATION_DEADLINE_EXCEEDED")
                    if may_resume is not None and not may_resume():
                        raise IsolationUnavailable("EXTENSION_LAUNCH_CANCELLED")
                    self._resume(pi)
                    execution = ExtensionProcess(self, pi, job, stdin, stdout, stderr, cleanup.pop_all())
                    process.pop_all()
                    return execution
            except (NativePathRefused, OSError, StageRefused):
                raise IsolationUnavailable("EXTENSION_ISOLATION_UNAVAILABLE") from None

    # -- run ----------------------------------------------------------------
    def run(self, workspace: Path, commands: Sequence[Sequence[str]], cwd_relative: str,
            timeout_s: int | None = None, cancel: "threading.Event | None" = None,
            max_output_bytes: int = 65536, admit=None,
            binding_factory=None, writeback_plan=None, apply_writeback=True, *,
            admitted_inputs: Mapping[str, str] | None = None,
            absolute_deadline: float | None = None) -> IsolatedRun:
        """Stage, verify, hold, launch, re-verify, resume, reclaim, revoke.

        Every failure before `ResumeThread` is INVALID: no host process runs unconfined, and no
        unverified staging tree is ever executed. Post-start execution/cleanup errors preserve
        process facts as UNKNOWN. Independent cleanup steps continue after a failure. Pins cover
        the finite reclamation attempt; unknown OS reclamation is not a perpetual hold guarantee.
        """
        _windows_only()
        workspace = Path(workspace).resolve()
        timeout = int(timeout_s or self.config.timeout_s)
        autonomous = admitted_inputs is not None
        if autonomous and (len(commands) != 1 or admit is None or binding_factory is None
                           or absolute_deadline is None or apply_writeback or writeback_plan):
            raise IsolationUnavailable("AUTONOMY_ISOLATION_PLAN_REQUIRED")
        def require_time():
            if absolute_deadline is not None and time.monotonic() >= absolute_deadline:
                raise IsolationUnavailable("ISOLATION_DEADLINE_EXCEEDED")
            if autonomous and cancel is not None and cancel.is_set():
                raise IsolationUnavailable("ISOLATION_CANCELLED_BEFORE_START")

        require_time()
        scanned = (_scan_admitted_inputs(workspace, admitted_inputs, cwd_relative)
                   if autonomous else scan(workspace))
        if not scanned.ok:
            raise StageRefused("WORKSPACE_LINKS_REFUSED",
                               "; ".join(f"{item['relative']}:{item['code']}" for item in scanned.refusals))
        parent = Path(self.config.staging_parent)
        staging = parent / f"g03-staging-{uuid.uuid4().hex[:10]}"
        profile_sid = None
        profile_text = ""
        profile_name = ""
        grants: list[tuple[Path, str]] = []
        holds: list[int] = []
        pi = job = None
        out_fd = err_fd = None
        identity_fd: int | None = None
        identity_path: Path | None = None
        slice_a_record: dict | None = None
        run_result: IsolatedRun | None = None
        try:
            if autonomous:
                materialize(scanned, staging, bounded=True)
            else:
                materialize(scanned, staging)
            require_time()
            results = staging / RESERVED_OUTPUT_DIR
            results.mkdir(exist_ok=True)
            (results / "pycache").mkdir(exist_ok=True)
            (results / "temp").mkdir(exist_ok=True)
            profile_sid, profile_text, profile_name = _ensure_profile(self.config.profile_prefix)
            for path, rights in ((self.runtime_root, "RX"), (staging, "RX"), (results, "M")):
                if _icacls(str(path), "/grant", f"*{profile_text}:(OI)(CI){rights}") != 0:
                    raise IsolationUnavailable("ISOLATION_ACL_GRANT_FAILED", str(path))
                grants.append((path, profile_text))
            cwd = staging / cwd_relative if cwd_relative not in ("", ".") else staging
            if not cwd.is_dir():
                raise StageRefused("STAGING_CWD_MISSING", cwd_relative)
            # The capture files are the HOST's, and they are created before the scan so that a
            # per-command verification has a stable baseline: the child writes into files the scan
            # already knows, instead of making new entries look like a swap.
            capture_paths = [(results / f"stdout-{index}.txt", results / f"stderr-{index}.txt")
                             for index in range(len(commands))]
            for out_path, err_path in capture_paths:
                for path in (out_path, err_path):
                    path.write_bytes(b"")
            staged_scan = scan(staging)
            if not staged_scan.ok:
                raise StageRefused("STAGING_LINKS_REFUSED",
                                   "; ".join(f"{item['relative']}:{item['code']}" for item in staged_scan.refusals))
            changes = verify_unchanged(staged_scan)
            if changes:
                raise StageRefused("STAGING_CHANGED_BEFORE_START", json.dumps(changes[:8]))
            admission = None
            binding = None
            if admit is not None:
                # Core binds the exact plan before anything starts. A refusal here is INVALID:
                # no process exists yet, and the caller never falls back to the host path.
                require_time()
                admission = admit(cwd, self._map_argv(commands[0]) if commands else [])
                if not isinstance(admission, dict) or not admission.get("admission_id"):
                    raise IsolationUnavailable("ISOLATION_ADMISSION_NOT_GRANTED")
                if autonomous:
                    absolute_deadline = _core_launch_deadline(admission, absolute_deadline)
                # Slice D: ONE Core admission binds identity + supply + writeback.
                # The factory sees the Core-issued receipt, never Host-invented ids.
                if binding_factory is not None:
                    binding = binding_factory(admission)
                    if not isinstance(binding, IsolationBinding):
                        raise IsolationUnavailable("ISOLATION_BINDING_INVALID")
                    # Slice A: the binding must BE the Core admission's own identity. A stale
                    # receipt from another run, an invented field, or a workspace the admission
                    # never minted is identity drift: refuse BEFORE any process exists.
                    drift = _binding_drift(binding, admission, cwd)
                    if drift:
                        raise IsolationUnavailable("ISOLATION_IDENTITY_DRIFT", drift)
            # Slice C/A: build the binding facts AFTER Core granted admission.
            # identity_dir is OUTSIDE staging, so staged_scan / verify_unchanged
            # baselines are unaffected; the container has no ACL for that dir and
            # reaches the facts only through the one read-only inherited handle.
            if binding is not None:
                if binding.supply is not None:
                    binding.supply.verify("before_start")
                facts = binding.facts(cwd)
                identity_path = Path(binding.identity_dir) / (
                    "identity-" + uuid.uuid4().hex[:10] + ".json")
                identity_path.write_bytes(json.dumps(facts, sort_keys=True,
                                                     separators=(",", ":")).encode("utf-8"))
                # Slice A receipt: the three identity facts as the Host holds them, the same
                # identity fields Core recorded (readable back from
                # native_isolation_admissions.payload), and the handle provenance. The child's
                # measured attestation and the terminal reclamation tri-state are appended as
                # they are measured; nothing here claims what was not proven.
                slice_a_record = {
                    "binding": facts,
                    "identity_handle": {"access": "READ_ONLY",
                                        "passed_via": "PROC_THREAD_ATTRIBUTE_HANDLE_LIST",
                                        "env_var": "ZONGHE_IDENTITY_HANDLE"},
                    "core_admission_identity": {name: admission.get(name) for name in
                                                ("admission_id", "workspace_id", "reservation_id",
                                                 "task_id", "run_id", "execution_cwd")},
                    "states": ["IDENTITY_BOUND_BEFORE_START"],
                    "child_attestations": [],
                    "attestation_matches": None,
                    "reclamation": "UNKNOWN"}
            # Pin the accepted names and regular read-only inputs, then compare against the
            # ORIGINAL accepted baseline: admission/acquisition must not bless altered bytes.
            holds = _hold_directories(staging, staged_scan)
            pinned_changes = _verify_inputs_unchanged(staged_scan)
            if pinned_changes:
                raise StageRefused("STAGING_CHANGED_BEFORE_START", json.dumps(pinned_changes[:8]))
            receipt: dict = {"schema": ISOLATION_SCHEMA, "staging": str(staging),
                             "profile": profile_text,
                             "held_directories": 1 + sum(entry.is_dir for entry in staged_scan.entries.values()),
                             "held_entries": len(holds),
                             "admission_id": (admission or {}).get("admission_id"),
                             "identity_binding": (binding.facts(cwd) if binding is not None else None),
                             "supply_verified": bool(binding and binding.supply),
                             "writeback": {
                                 "plan_count": len(writeback_plan or ()),
                                 "admission_id": (admission or {}).get("admission_id"),
                                 "allowed": sorted(binding.writeback.allowed) if (binding and binding.writeback) else [],
                                 "protected": sorted(binding.writeback.protected) if (binding and binding.writeback) else [],
                                 "journal_dir": str(binding.writeback.journal_dir) if (binding and binding.writeback) else None,
                                 "results": [], "refusals": [], "settlement": "NOT_STARTED"},
                             "commands": []}
            if slice_a_record is not None:
                # Absence means OFF: an unbound run records no slice A section at all.
                receipt["slice_a"] = slice_a_record
            combined_out, combined_err = bytearray(), bytearray()
            worst = 0
            truncated = False
            last_pid, last_survivors = 0, 0
            for index, argv in enumerate(commands):
                argv_list = self._map_argv(argv)
                out_path, err_path = capture_paths[index]
                # Re-scan per command: a previous command's output is part of the tree now, and
                # comparing it against the first scan would report a legitimate write as a swap.
                current_scan = scan(staging)
                if not current_scan.ok:
                    raise StageRefused("STAGING_LINKS_REFUSED",
                                       "; ".join(f"{item['relative']}:{item['code']}" for item in current_scan.refusals))
                pre = _verify_inputs_unchanged(staged_scan) + verify_unchanged(current_scan)
                if pre:
                    raise StageRefused("STAGING_CHANGED_BEFORE_START", json.dumps(pre[:8]))
                # Slice A: the identity facts are re-bound at EVERY start through a fresh
                # read-only fd -- _launch closes its fd after each launch, so reusing the
                # first command's closed fd would break the binding for later commands.
                identity_fd = os.open(str(identity_path), os.O_RDONLY) if identity_path else None
                require_time()
                if autonomous:
                    launch_identity_fd, identity_fd = identity_fd, None
                    pi, job, out_fd, err_fd = self._launch(
                        profile_sid, argv_list, cwd, out_path, err_path, launch_identity_fd, bounded_capture=True)
                else:
                    pi, job, out_fd, err_fd = self._launch(profile_sid, argv_list, cwd,
                                                           out_path, err_path, identity_fd)
                identity_fd = None  # fd ownership passed to _launch (closed in its finally)
                # The child exists but has not run: re-verify the tree it is about to execute.
                late = _verify_inputs_unchanged(staged_scan) + verify_unchanged(current_scan)
                if late:
                    self._close(pi, job)
                    pi = job = None
                    os.close(out_fd)
                    os.close(err_fd)
                    out_fd = err_fd = None
                    raise StageRefused("STAGING_CHANGED_BEFORE_START", json.dumps(late[:8]))
                require_time()
                if autonomous and binding.supply is not None:
                    binding.supply.verify("before_resume")
                    require_time()
                self._resume(pi)
                process_id = int(pi.dwProcessId)
                code = None
                timed_out = cancelled = False
                survivors = -1
                execution_error = ""
                capture = _BoundedCapture(out_fd, err_fd, max_output_bytes) if autonomous else None
                if capture is not None:
                    out_fd = err_fd = None
                try:
                    if capture is None:
                        code, timed_out, cancelled = self._wait(pi, job, timeout, cancel)
                    else:
                        code, timed_out, cancelled = self._wait(
                            pi, job, timeout, cancel, absolute_deadline=absolute_deadline,
                            limits=lambda: capture.failure or _scratch_limit(results))
                except Exception as exc:
                    # Execution already began: retain its actual identity and settle UNKNOWN.
                    # Exception strings may contain private paths/data and never enter receipts.
                    execution_error = getattr(exc, "code", "ISOLATION_WAIT_FAILED")
                try:
                    survivors = self._close(pi, job)
                except Exception:
                    execution_error = execution_error or "ISOLATION_RECLAIM_FAILED"
                finally:
                    pi = job = None  # _close always closes the OS ownership handles.
                out = err = b""
                for index, fd in enumerate((out_fd, err_fd)):
                    if fd is None:
                        continue
                    try:
                        data = _read_capture(fd, max_output_bytes)
                        if index == 0:
                            out = data
                        else:
                            err = data
                    except Exception:
                        execution_error = execution_error or "ISOLATION_CAPTURE_FAILED"
                    try:
                        os.close(fd)
                    except OSError:
                        execution_error = execution_error or "ISOLATION_CAPTURE_FAILED"
                out_fd = err_fd = None
                if capture is not None:
                    out, err, failure = capture.finish()
                    execution_error = (execution_error or failure or _scratch_limit(results)
                                       or ("ISOLATION_DEADLINE_EXCEEDED"
                                           if time.monotonic() > absolute_deadline else ""))
                    clipped = execution_error == "ISOLATION_OUTPUT_LIMIT"
                else:
                    clipped = len(out) >= max_output_bytes or len(err) >= max_output_bytes
                truncated = truncated or clipped
                combined_out += out
                combined_err += err
                receipt["commands"].append({"argv": argv_list, "exit": code,
                                            "timed_out": timed_out, "cancelled": cancelled,
                                            "survivors": survivors, "process_id": process_id,
                                            "execution_error": execution_error,
                                            "stdout_bytes": len(out), "stderr_bytes": len(err)})
                if slice_a_record is not None:
                    # Slice A 留痕: whatever the child measured about its identity handle and
                    # the container, recorded and compared against the Host's own binding --
                    # including on the error paths (the early return below still carries it).
                    _record_child_attestation(slice_a_record, index, binding, cwd, results)
                if execution_error or timed_out or cancelled or clipped or survivors != 0:
                    run_result = IsolatedRun(None, bytes(combined_out), bytes(combined_err), timed_out,
                                             cancelled, None, [], process_id, str(cwd), survivors == 0,
                                             survivors, clipped, receipt, execution_error=execution_error)
                    return run_result
                worst = code or 0
                last_pid, last_survivors = process_id, survivors
            # ---- R58 / R23 slice B: the ONLY Host channel that writes the real workspace.
            # The plan is Host-declared and is executed through the SAME binding that Core's
            # admission produced. Every refusal precedes ANY target write. A legal write
            # settles its DURABLE journal; a post-write settlement failure keeps the journal
            # and the actual on-disk bytes as facts and records UNKNOWN, never a fake success.
            wb_unknown = False
            if writeback_plan and not apply_writeback:
                # R58b: the merge-back already landed BEFORE Core minted the check snapshot,
                # so the check can actually match its admitted snapshot. Never write twice.
                receipt["writeback"]["settlement"] = "DEFERRED_TO_PRE_CHECK_STAGE"
            elif writeback_plan and binding is not None and binding.writeback is not None:
                for item in writeback_plan:
                    rel = str(item.get("rel", "")) if isinstance(item, dict) else ""
                    try:
                        content = base64.b64decode(str(item.get("content_b64", "")), validate=True)
                        target = Path(workspace) / rel
                        preimage = target.read_bytes() if target.is_file() else b""
                        outcome = binding.writeback.write(rel, content, preimage=preimage)
                        receipt["writeback"]["results"].append({
                            "rel": rel, "state": outcome["state"],
                            "on_disk_digest_matches": outcome["on_disk_digest_matches"],
                            "invocation": outcome["invocation"]})
                    except WritebackRefused as refused:
                        receipt["writeback"]["refusals"].append({"rel": rel, "code": refused.code})
                    except Exception:
                        # A crash between the write and the journal settlement must not be
                        # reported as a clean refusal: the durable journal is the authority.
                        receipt["writeback"]["refusals"].append(
                            {"rel": rel, "code": "WRITEBACK_UNEXPECTED_FAILURE"})
                        wb_unknown = True
                states = [r["state"] for r in receipt["writeback"]["results"]]
                if any(s != "SETTLED_KNOWN" for s in states):
                    wb_unknown = True
                receipt["writeback"]["settlement"] = (
                    "UNKNOWN" if wb_unknown else
                    ("SETTLED_KNOWN" if states and all(s == "SETTLED_KNOWN" for s in states)
                     else "NO_LEGAL_WRITE"))
            elif writeback_plan:
                # A declared plan with no bound writeback channel is a named no-start refusal,
                # never a silent drop of the plan.
                receipt["writeback"]["settlement"] = "WRITEBACK_CHANNEL_UNAVAILABLE"
                wb_unknown = True
            if slice_a_record is not None:
                # Slice A: the full-run attestation comparison settles only on the normal path;
                # error paths keep the per-command records and `attestation_matches` stays None.
                slice_a_record["attestation_matches"] = bool(slice_a_record["child_attestations"]) and all(
                    item["facts_match"] for item in slice_a_record["child_attestations"])
            run_result = IsolatedRun(worst, bytes(combined_out), bytes(combined_err), False, False,
                                     None, [], last_pid, str(cwd), last_survivors == 0,
                                     last_survivors, False, receipt)
            if wb_unknown:
                # Honest settlement: the container command facts stand, but the merge-back
                # effect is UNKNOWN and must not be presented as a fully settled success.
                run_result.execution_error = "WRITEBACK_SETTLEMENT_UNKNOWN"
                run_result.exit_code = None
            return run_result
        finally:
            cleanup: list[dict] = []

            def step(component, action):
                # Only fixed local component/result codes enter the receipt, never exceptions.
                try:
                    code = action() or "OK"
                except Exception:
                    code = "EXCEPTION"
                cleanup.append({"component": component, "code": code})

            # Reclamation must precede pin release, including failures before the final result.
            if pi is not None and job is not None:
                step("job", lambda: "OK" if self._close(pi, job) == 0 else "UNPROVEN")
            for index, fd in enumerate((out_fd, err_fd)):
                if fd is not None:
                    step(f"capture_{index}", lambda fd=fd: os.close(fd))
            for index, handle in enumerate(holds):
                step(f"hold_{index}", lambda handle=handle:
                     "OK" if _kernel.CloseHandle(handle) else "BOOL_FALSE")
            for index, (path, text) in enumerate(grants):
                step(f"grant_{index}", lambda path=path, text=text:
                     "OK" if _icacls(str(path), "/remove", f"*{text}") == 0 else "NONZERO")
            if profile_name:
                step("profile", lambda:
                     "OK" if _userenv.DeleteAppContainerProfile(profile_name) == 0 else "NONZERO")

                def profile_absent():
                    local = os.environ.get("LOCALAPPDATA")
                    if not local or not Path(local).is_absolute():
                        return "PATH_UNAVAILABLE"
                    try:
                        os.lstat(Path(local) / "Packages" / profile_name)
                    except FileNotFoundError:
                        return "OK"
                    return "REMAINS"

                step("profile_path", profile_absent)

            def remove_identity_file(path=identity_path):
                # Slice A: the identity fixture is Host-owned; it is removed with the rest of
                # the case and its absence is a measured cleanup step, never an assumption.
                if path is None:
                    return "OK"
                try:
                    os.lstat(path)
                except FileNotFoundError:
                    return "OK"
                try:
                    os.unlink(path)
                    return "OK"
                except OSError:
                    return "REMAINS"

            step("identity_file", remove_identity_file)

            def remove_staging():
                # Verify the actual absolute deletion target immediately before recursion.
                # Trusted-parent/mutable-ancestor limits still apply; never follow a root reparse.
                resolved_parent = parent.resolve(strict=True)
                try:
                    state = os.lstat(staging)
                except FileNotFoundError:
                    return "OK"
                target = staging.resolve(strict=True)
                if (getattr(state, "st_file_attributes", 0) & REPARSE_POINT
                        or target == resolved_parent or not target.is_relative_to(resolved_parent)
                        or target.parent != resolved_parent):
                    return "UNSAFE_TARGET"
                shutil.rmtree(target)
                try:
                    os.lstat(target)
                except FileNotFoundError:
                    return "OK"
                return "REMAINS"

            step("staging", remove_staging)
            if run_result is not None:
                run_result.receipt["cleanup"] = cleanup
                if any(item["code"] != "OK" for item in cleanup):
                    # Mutate the returned fact object after all cleanup, without masking started
                    # execution as a no-start refusal or changing the measured reclamation fact.
                    run_result.execution_error = run_result.execution_error or "ISOLATION_CLEANUP_FAILED"
                    run_result.exit_code = None
                if isinstance(run_result.receipt.get("slice_a"), dict):
                    # Slice A tri-state, from the measured job facts and the measured cleanup
                    # steps only; computed AFTER the cleanup-failure mutation above.
                    run_result.receipt["slice_a"]["reclamation"] = _reclamation_state(
                        run_result, cleanup)

    def _map_argv(self, argv: Sequence[str]) -> list[str]:
        """Map the allow-listed program onto the dedicated runtime copy.

        `run_tests` commands are `python`/`pytest` in practice. Anything else is refused rather
        than launched from a host path the container may not reach — a fail-closed answer, not a
        path that silently runs the host binary.
        """
        tokens = [str(token) for token in argv]
        if not tokens:
            raise IsolationUnavailable("ISOLATION_ARGV_EMPTY")
        program = Path(tokens[0]).name.lower()
        for suffix in (".exe", ".cmd", ".bat", ".com"):
            if program.endswith(suffix):
                program = program[: -len(suffix)]
                break
        runtime_python = self.runtime_root / "python.exe"
        if program in ("python", "python3", "py"):
            return [str(runtime_python), "-I", "-B", *tokens[1:]]
        if program == "pytest":
            return [str(runtime_python), "-I", "-B", "-m", "pytest", *tokens[1:]]
        raise IsolationUnavailable("ISOLATION_PROGRAM_UNSUPPORTED", tokens[0])


class ExtensionProcess:
    """Owns the process, Job, streams, grants and profile until the Host closes it."""

    ownership_mechanism = "windows_job"

    def __init__(self, isolation, pi, job, stdin, stdout, stderr, cleanup):
        self.pid = int(pi.dwProcessId)
        self.stdin, self.stdout, self.stderr = stdin, stdout, stderr
        self._isolation, self._pi, self._job, self._cleanup = isolation, pi, job, cleanup
        self._lock = threading.Lock()
        self._exit = None
        self.reclaimed_known = False

    def _poll(self):
        if self._pi and _kernel.WaitForSingleObject(self._pi.hProcess, 0) == 0:
            code = w.DWORD()
            if _kernel.GetExitCodeProcess(self._pi.hProcess, ctypes.byref(code)):
                self._exit = int(code.value)
        return self._exit

    def poll(self):
        with self._lock:
            return self._poll()

    def wait(self, timeout):
        deadline = time.monotonic() + timeout
        while (exit_code := self.poll()) is None:
            if time.monotonic() >= deadline:
                raise TimeoutError
            time.sleep(.01)
        return exit_code

    def signal(self):
        with self._lock:
            if self._job:
                _kernel.TerminateJobObject(self._job, 1)

    def tree_empty(self):
        with self._lock:
            return self._isolation._survivors(self._job) == 0 if self._job else self.reclaimed_known

    def close(self):
        with self._lock:
            if not self._job:
                return self._exit
            if self._poll() is None:
                _kernel.TerminateJobObject(self._job, 1)
                _kernel.WaitForSingleObject(self._pi.hProcess, 1000)
            self._poll()
            empty = False
            try:
                empty = self._isolation._close(self._pi, self._job) == 0
            finally:
                self._pi = self._job = None
                try:
                    self._cleanup.close()
                except (OSError, IsolationUnavailable):
                    empty = False
            self.reclaimed_known = empty
            return self._exit


def _extension_environment(scratch, credentials):
    values = {name: os.environ[name] for name in ("SystemRoot", "LOCALAPPDATA")}
    values["TEMP"] = values["TMP"] = values["TMPDIR"] = str(scratch)
    for name, value in (credentials or {}).items():
        if not re.fullmatch(r"MCP_[A-Z0-9_]{1,120}", name) or "\0" in value:
            raise IsolationUnavailable("EXTENSION_ISOLATION_ENV_REFUSED")
        values[name] = value
    return ctypes.create_unicode_buffer("".join(f"{k}={v}\0" for k, v in sorted(values.items(), key=lambda item: item[0].upper())) + "\0")


def _delete_extension_profile(profile):
    if _userenv.DeleteAppContainerProfile(profile) != 0:
        raise IsolationUnavailable("EXTENSION_PROFILE_RECLAIM_UNPROVEN")
    if (Path(os.environ["LOCALAPPDATA"]) / "Packages" / profile).exists():
        raise IsolationUnavailable("EXTENSION_PROFILE_RECLAIM_UNPROVEN")


def _remove_extension_grant(path, sid):
    if _extension_acl(str(path), "/remove:g", f"*{sid}", timeout=2):
        raise IsolationUnavailable("EXTENSION_ACL_RECLAIM_UNPROVEN")


def _extension_acl(*args, timeout):
    system = Path(os.environ["SystemRoot"])
    if not system.is_absolute():
        raise IsolationUnavailable("EXTENSION_ISOLATION_ACL_REFUSED")
    try:
        return subprocess.run([str(system / "System32" / "icacls.exe"), *args],
                              env={"SystemRoot": str(system)}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              creationflags=subprocess.CREATE_NO_WINDOW, timeout=timeout, check=False).returncode
    except subprocess.TimeoutExpired:
        raise IsolationUnavailable("EXTENSION_ISOLATION_ACL_TIMEOUT") from None


def _remove_extension_scratch(path, parent):
    if path.resolve(strict=True).parent != parent or path.lstat().st_file_attributes & REPARSE_POINT:
        raise IsolationUnavailable("EXTENSION_SCRATCH_RECLAIM_UNPROVEN")
    count, size = 0, 0
    pending = [path]
    while pending:
        with os.scandir(pending.pop()) as children:
            for child in children:
                count += 1
                state = child.stat(follow_symlinks=False)
                if state.st_file_attributes & REPARSE_POINT:
                    raise IsolationUnavailable("EXTENSION_SCRATCH_RECLAIM_UNPROVEN")
                if stat.S_ISDIR(state.st_mode):
                    pending.append(child.path)
                elif stat.S_ISREG(state.st_mode):
                    size += state.st_size
                if count > 512 or size > 32 * 1024 * 1024:
                    raise IsolationUnavailable("EXTENSION_SCRATCH_RECLAIM_UNPROVEN")
    shutil.rmtree(path)


def _is_result_entry(relative: str) -> bool:
    # Only the top-level reserved output tree is writable; src/results is an input.
    return relative.split("/", 1)[0].casefold() == RESERVED_OUTPUT_DIR


def _verify_inputs_unchanged(scanned: ScanResult) -> list[dict]:
    """Keep the first accepted input baseline while permitting ordinary result-file writes."""
    return [change for change in verify_unchanged(scanned)
            if not _is_result_entry(change["relative"])]


def _scan_extension_inputs(root, expected, deadline):
    """Enumerate the exact finite inventory before reading a candidate file."""
    root_identity = identify(root.parent, root.name)
    if not root_identity.is_dir or root_identity.reparse or not 1 <= len(expected) <= 8192:
        raise IsolationUnavailable("EXTENSION_INVENTORY_REFUSED")
    dirs = {parent.as_posix() for filename in expected for parent in Path(filename).parents if parent.name}
    entries, pending, total = {}, [root], 0
    while pending:
        with os.scandir(pending.pop()) as children:
            for child in children:
                if deadline is not None and time.monotonic() >= deadline:
                    raise IsolationUnavailable("ISOLATION_DEADLINE_EXCEEDED")
                path = Path(child.path)
                name = path.relative_to(root).as_posix()
                state = child.stat(follow_symlinks=False)
                if state.st_file_attributes & REPARSE_POINT or _is_result_entry(name):
                    raise IsolationUnavailable("EXTENSION_INVENTORY_REFUSED")
                if stat.S_ISDIR(state.st_mode) and name in dirs:
                    pending.append(path)
                    entries[name] = identify(root, name)
                elif stat.S_ISREG(state.st_mode) and name in expected:
                    limit = min(64 * 1024 * 1024, 256 * 1024 * 1024 - total)
                    entry = identify(root, name, max_bytes=limit)
                    if entry.links != 1 or entry.reparse or entry.digest != expected[name]:
                        raise IsolationUnavailable("EXTENSION_INVENTORY_CHANGED")
                    entries[name] = entry
                    total += entry.size
                else:
                    raise IsolationUnavailable("EXTENSION_INVENTORY_REFUSED")
    if set(entries) != set(expected) | dirs:
        raise IsolationUnavailable("EXTENSION_INVENTORY_CHANGED")
    return ScanResult(root, root_identity, entries)


def _hold_directories(root: Path, scanned: ScanResult, *, plain_streams=False) -> list[int]:
    """Pin accepted names/inputs through the finite job-reclamation attempt.

    Directory handles omit DELETE sharing; input-file handles also omit WRITE sharing. Results
    remain writable. The same opened handle must match the accepted identity and must not be a
    reparse point. Proven reclamation precedes normal release; OS uncertainty releases resources
    after the bounded attempt and stays UNKNOWN. This bounds races on existing entries without
    making ancestors, interpreter bytes, or the entire namespace immutable against the host.
    """
    if scanned.root_identity is None or not scanned.ok:
        raise IsolationUnavailable("ISOLATION_ROOT_NOT_HOLDABLE", "no accepted root identity")
    targets = [(root, scanned.root_identity)] + [
        (root / relative, entry) for relative, entry in scanned.entries.items()
        if entry.is_dir or not _is_result_entry(relative)
    ]
    handles: list[int] = []
    try:
        for path, expected in targets:
            handle = _kernel.CreateFileW(
                str(path), _GENERIC_READ, _HOLD_SHARE if expected.is_dir else 0x1,
                None, _OPEN_EXISTING,
                _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT, None,
            )
            if not handle or handle == _INVALID_HANDLE_VALUE:
                raise IsolationUnavailable("ISOLATION_ROOT_NOT_HOLDABLE",
                                           f"{path}: err={ctypes.get_last_error()}")
            handles.append(handle)
            info = _BY_HANDLE_FILE_INFORMATION()
            if not _kernel.GetFileInformationByHandle(handle, ctypes.byref(info)):
                raise IsolationUnavailable("ISOLATION_HELD_IDENTITY_UNAVAILABLE", str(path))
            index = (int(info.nFileIndexHigh) << 32) | int(info.nFileIndexLow)
            attrs = int(info.dwFileAttributes)
            if (attrs & REPARSE_POINT or bool(attrs & stat.FILE_ATTRIBUTE_DIRECTORY) != expected.is_dir
                    or int(info.dwVolumeSerialNumber) != expected.volume_serial
                    or index != expected.file_index
                    or int(info.nNumberOfLinks) != expected.links):
                raise IsolationUnavailable("ISOLATION_HELD_IDENTITY_CHANGED", str(path))
            if plain_streams and not expected.is_dir:
                streams = ctypes.create_string_buffer(8192)
                if (not _kernel.GetFileInformationByHandleEx(handle, 7, streams, len(streams))
                        or w.DWORD.from_buffer(streams).value or w.DWORD.from_buffer(streams, 4).value != 14
                        or streams.raw[24:38] != "::$DATA".encode("utf-16-le")):
                    raise IsolationUnavailable("EXTENSION_FILE_STREAM_REFUSED")
    except BaseException:
        for handle in handles:
            _kernel.CloseHandle(handle)
        raise
    return handles


#: The OS bootstrap variables a container child needs to start. Measured: dropping
#: `LOCALAPPDATA` (the AppContainer profile's own folder root) makes `CreateProcessW` fail with
#: error 203 before the image is even loaded; every other key here is the ordinary Windows set.
_ENVIRONMENT_ALLOWLIST = (
    "SystemRoot", "WINDIR", "SystemDrive", "ComSpec", "PATH", "PATHEXT", "TEMP", "TMP",
    "USERPROFILE", "APPDATA", "LOCALAPPDATA", "USERNAME", "USERDOMAIN", "HOMEDRIVE", "HOMEPATH",
    "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "COMMONPROGRAMFILES",
    "COMMONPROGRAMW6432", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER", "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION", "NUMBER_OF_PROCESSORS", "COMPUTERNAME", "PUBLIC", "ALLUSERSPROFILE", "OS",
)


def _environment_block(staging_root: Path, identity_handle: int | None = None, *,
                       disable_pytest_plugins: bool = False) -> ctypes.Array:
    """Explicit bootstrap environment with temp/cache paths anchored at staging/results.

    Python ignores PYTHON* variables under -I; -B in the actual argv enforces no bytecode writes.
    The cache path is still staging-owned for consumers that read the environment explicitly.
    AppContainer rewrites TEMP/TMP to its private profile; TMPDIR keeps Python tempfile in results.
    """
    values = {key: os.environ[key] for key in _ENVIRONMENT_ALLOWLIST if key in os.environ}
    values["PYTHONDONTWRITEBYTECODE"] = "1"
    results = staging_root / RESERVED_OUTPUT_DIR
    values["TEMP"] = values["TMP"] = values["TMPDIR"] = str(results / "temp")
    values["PYTHONPYCACHEPREFIX"] = str(results / "pycache")
    values["PYTHONIOENCODING"] = "utf-8"
    if disable_pytest_plugins:
        values["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
        values["PYTEST_ADDOPTS"] = "-p no:cacheprovider"
    if identity_handle is not None:  # slice A: the child learns ONLY this handle
        values["ZONGHE_IDENTITY_HANDLE"] = str(identity_handle)
    block = "".join(f"{key}={value}\0" for key, value in sorted(values.items(), key=lambda item: item[0].upper())) + "\0"
    return ctypes.create_unicode_buffer(block)


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class _BoundedCapture:
    """Drain only Host pipe handles and enforce the combined budget as bytes arrive."""

    def __init__(self, stdout_fd, stderr_fd, limit):
        self._buffers = (bytearray(), bytearray())
        self._remaining = limit
        self._lock = threading.Lock()
        self._failure = ""
        self._readers = [
            threading.Thread(target=self._drain, args=(fd, index), daemon=True)
            for index, fd in enumerate((stdout_fd, stderr_fd))
        ]
        for reader in self._readers:
            reader.start()

    @property
    def failure(self):
        with self._lock:
            return self._failure

    def _drain(self, fd, index):
        try:
            while block := os.read(fd, 65536):
                with self._lock:
                    kept = min(len(block), self._remaining)
                    self._buffers[index].extend(block[:kept])
                    self._remaining -= kept
                    if kept != len(block):
                        self._failure = "ISOLATION_OUTPUT_LIMIT"
                        return
        except OSError:
            with self._lock:
                self._failure = self._failure or "ISOLATION_CAPTURE_FAILED"
        finally:
            os.close(fd)

    def finish(self):
        for reader in self._readers:
            reader.join(timeout=1)
        with self._lock:
            failure = self._failure
            if any(reader.is_alive() for reader in self._readers):
                failure = failure or "ISOLATION_CAPTURE_UNCLOSED"
            return bytes(self._buffers[0]), bytes(self._buffers[1]), failure


def _scratch_limit(results: Path) -> str:
    count = size = 0
    try:
        for root, dirs, files in os.walk(results, followlinks=False):
            for name in dirs + files:
                entry = (Path(root) / name).lstat()
                count += 1
                if getattr(entry, "st_file_attributes", 0) & REPARSE_POINT:
                    return "ISOLATION_SCRATCH_UNSAFE"
                if stat.S_ISREG(entry.st_mode):
                    size += entry.st_size
                if count > 512 or size > 32 * 1024 * 1024:
                    return "ISOLATION_SCRATCH_LIMIT"
    except FileNotFoundError:
        pass  # The sandbox may remove temporary entries while being observed.
    except OSError:
        return "ISOLATION_SCRATCH_UNPROVEN"
    return ""


def _read_capture(fd: int, cap: int = 65536) -> bytes:
    """Read the capture file through the descriptor the host opened before the child ran.

    Reading by path would let a child that can write `results/` replace the file between exit and
    readback; the descriptor pins the file the host created.
    """
    os.lseek(fd, 0, os.SEEK_SET)
    chunks = bytearray()
    while len(chunks) < cap:
        block = os.read(fd, min(65536, cap - len(chunks)))
        if not block:
            break
        chunks += block
    return bytes(chunks)

"""Window-side peer-frame tee — an OPT-IN diagnostics harness, extracted from R81.

**What this is.** A byte-exact mirror of the `ZR-ABI/0.5` peer's stdio exchange, written to a
local file while a window/diagnostic script runs: every spawn of the long-lived peer is logged
with a `SPAWN` marker, and each read/write on the peer's stdin/stdout/stderr is logged with
`IN`/`OUT`/`ERR` markers (nanosecond timestamps + lengths) followed by the exact bytes seen.
`summarize_peer_frames` parses that file back: per-stream byte counts, `SPAWN` records, and —
for the framed `IN`/`OUT` streams — the 4-byte big-endian length frames the ABI speaks
(`struct.unpack(">I", header)` per `real_core_client_v05._read_loop`), reduced to small
`last_frames` summaries.

**Provenance (R81, 2026-11-21).** This is the harness-level persistence of the window-side
tee that `outputs/g01-g22-20261103/r81-window-20261121/r81_g10_hy4_edit_probe.py` carried
inline (`install_peer_tee` / `_TeeReader` / `_TeeWriter` / `summarize_peer_frames`). It is
what localized the R80/R81 `BACKEND_UNAVAILABLE` root cause: with the peer's frames on disk,
the failed handshake and the exact Core stderr became readable after the fact. The marker
file format (`SPAWN/IN/OUT/ERR/…-CLOSE` + raw bytes) is byte-compatible with the R81
capture, so old `R81-PEER-FRAMES.raw` files remain parseable.

**Opt-in discipline — this module must never change product default behavior.**

- Nothing in the product imports it (enforced by
  `tests/contract/test_peer_frame_capture_harness.py`). It is mounted by window/diagnostic
  scripts with an explicit `sys.path` insert of the Runtime `src/` plus
  `from zonghe_runtime.runtime.peer_frame_capture import install_peer_tee, summarize_peer_frames`.
- `install_peer_tee` patches `subprocess.Popen` **in the calling process only**, and
  `PeerFrameTee.uninstall()` (or the context manager) restores the original exactly.
- The patch is classification-gated: only spawns of the long-lived peer are wrapped. The peer
  is recognized by argv containing `peer_module` (default `veritas.zr_abi_v05`) **and** the
  `--host-config` flag — the same shape `real_core_client_v05` spawns (`--meta-root …
  --host-config …`, stdin/stdout/stderr all PIPE). Every other spawn — tools, jobs, and the
  short-lived identity/publication probes (`veritas.zr_abi_v05 --workspace-identity` /
  `--export-schema`, which run under `subprocess.run(capture_output=True)`) — passes through
  byte-for-byte untouched.

**The R81 attempt-0 lesson is encoded in the defaults.** Attempt-0 of the R81 probe wrapped
*every* spawn and broke the Core identity check, losing the attempt at zero cost of model
requests but one window run. Two concrete hazards, both measured:

1. `Popen.communicate()` unconditionally closes a *truthy* `self.stdin` in its `finally`
   (`subprocess.Popen.communicate`). The identity probes run with `stdin=DEVNULL`, so
   `proc.stdin` is `None`; wrapping that `None` produces a truthy wrapper whose `close()`
   then raises ``AttributeError: 'NoneType' object has no attribute 'close'`` (reproduced on
   Python 3.14.0 / Windows). Hence the None-guards below: a stream that is `None` is never
   wrapped.
2. The identity probe's `communicate()` path is load-bearing for product startup
   (`CoreUnavailable('Core identity/publication process unavailable')` on any deviation).
   Wrapping it is therefore opt-in twice over: behind `include_identity_process=True`, and
   marked with distinct `IOUT/IERR/IIN` tag prefixes so its unframed JSON output can never be
   mistaken for framed peer traffic by the parser.

**What this is not.** Not telemetry, not a logging subsystem, not an authority surface: it
writes one local file the caller chose, decides nothing, and is silent unless explicitly
installed. Log-write failures are recorded on `PeerFrameTee.errors` and never propagate into
the captured stream — a diagnostics tee must not be able to break the exchange it watches.
"""

from __future__ import annotations

import json
import re
import struct
import subprocess
import threading
import time
from pathlib import Path
from typing import Self

__all__ = ["DEFAULT_PEER_MODULE", "PeerFrameTee", "install_peer_tee", "summarize_peer_frames"]

#: The argv marker of the ZR-ABI peer. The long-lived peer is a spawn whose argv contains
#: this string AND `--host-config`; identity/publication probes contain the module but not
#: the flag (see the R81 attempt-0 note in the module docstring).
DEFAULT_PEER_MODULE = "veritas.zr_abi_v05"

#: `last_frames` window size, kept from the R81 probe (`frames[-8:]`).
DEFAULT_LAST_FRAMES = 8

#: Stream tags. Plain `IN/OUT/ERR` are the framed long-lived peer; the `I`-prefixed variants
#: are the opt-in identity/publication captures (unframed JSON, never frame-parsed).
_TAG = rb"(OUT\d+|ERR\d+|IN\d+|IOUT\d+|IERR\d+|IIN\d+)"

#: One regex, R81-shaped with R81 group numbering: 1 = data tag, 2 = timestamp ns,
#: 3 = byte count; 4 = SPAWN literal, 5 = pid, 6 = argv; 7 = close tag.
_MARKER_RE = re.compile(
    _TAG + rb" (\d+) n=(\d+)\n"
    rb"|(SPAWN) \d+ pid=(\d+) argv=([^\n]*)\n"
    rb"|" + _TAG + rb"-CLOSE \d+\n"
)

#: The one active tee allowed per process. Double installation would double-wrap
#: `subprocess.Popen` and duplicate every captured byte, so it is refused.
_ACTIVE_TEE: PeerFrameTee | None = None


class _TeeReader:
    """Wraps a pipe reader; every read is mirrored to the tee log under its tag."""

    def __init__(self, stream, tag: str, tee: PeerFrameTee):
        self._stream = stream
        self._tag = tag
        self._tee = tee
        self._close_recorded = False

    def fileno(self):
        return self._stream.fileno()

    def readable(self):
        return self._stream.readable()

    def read(self, n=-1):
        data = self._stream.read(n)
        self._record(data)
        return data

    def _record(self, data):
        if data:
            self._tee._log(f"{self._tag} {time.time_ns()} n={len(data)}\n".encode(), data)

    def _record_close(self):
        if not self._close_recorded:
            self._close_recorded = True
            self._tee._log(f"{self._tag}-CLOSE {time.time_ns()}\n".encode())

    def close(self):
        try:
            self._stream.close()
        finally:
            self._record_close()


class _TeeWriter:
    """Wraps a pipe writer; every accepted write is mirrored to the tee log under its tag."""

    def __init__(self, stream, tag: str, tee: PeerFrameTee):
        self._stream = stream
        self._tag = tag
        self._tee = tee

    def write(self, data):
        n = self._stream.write(data)
        self._tee._log(f"{self._tag} {time.time_ns()} n={n}\n".encode(), bytes(data[:n]))
        return n

    def flush(self):
        return self._stream.flush()

    def fileno(self):
        return self._stream.fileno()

    def writable(self):
        return self._stream.writable()

    def close(self):
        try:
            self._stream.close()
        finally:
            self._tee._log(f"{self._tag}-CLOSE {time.time_ns()}\n".encode())


class PeerFrameTee:
    """One installed tee. Owns the log file, the spawn records and the `Popen` patch.

    Create through :func:`install_peer_tee`; uninstalling restores the original
    `subprocess.Popen` exactly. Usable as a context manager.
    """

    def __init__(self, output_path, *, include_identity_process: bool = False,
                 peer_module: str = DEFAULT_PEER_MODULE):
        self.path = Path(output_path)
        self.include_identity_process = bool(include_identity_process)
        self.peer_module = str(peer_module)
        #: Records of every captured spawn: {spawn_id, pid, argv, class}.
        self.spawns: list[dict] = []
        #: Non-fatal tee-side failures (e.g. log file closed under a live stream).
        self.errors: list[str] = []
        self._file = open(self.path, "wb", buffering=0)
        self._lock = threading.Lock()
        self._orig_popen = None

    @property
    def is_installed(self) -> bool:
        return self._orig_popen is not None

    def _log(self, marker: bytes, data: bytes = b"") -> None:
        """Append one marker (plus payload) under the lock. Never raises into the stream."""
        try:
            with self._lock:
                self._file.write(marker)
                if data:
                    self._file.write(data)
        except (OSError, ValueError) as exc:  # closed file / full disk: diagnose, never break
            self.errors.append(f"{type(exc).__name__}: {exc}")

    def _tokens(self, argv) -> list[str]:
        """The argv as string tokens, R81-style (`-m veritas.zr_abi_v05` stays one token)."""
        try:
            return [str(x) for x in (argv if isinstance(argv, (list, tuple)) else [argv])]
        except Exception:  # a malformed argv is diagnosed, not fatal
            return []

    def _classify(self, argv) -> str | None:
        """'peer' | 'identity' | None — the R81 gate, as an explicit function."""
        tokens = self._tokens(argv)
        if self.peer_module not in " ".join(tokens):
            return None
        if "--host-config" in tokens:
            return "peer"
        return "identity" if self.include_identity_process else None

    def _capture(self, proc: subprocess.Popen, argv) -> None:
        """Wrap a freshly spawned process if and only if it is the selected peer.

        The `is not None` guards are the R81 attempt-0 fix, measured on Python 3.14.0:
        `communicate()` closes a truthy `self.stdin` in its `finally`, and the identity
        probes spawn with `stdin=DEVNULL` (`proc.stdin is None`), so wrapping `None`
        breaks the Core identity check with `AttributeError`.
        """
        klass = self._classify(argv)
        if klass is None:
            return
        tokens = self._tokens(argv)
        spawn_id = len(self.spawns)
        self.spawns.append({"spawn_id": spawn_id, "pid": proc.pid,
                            "argv": " ".join(tokens), "class": klass})
        prefix = "" if klass == "peer" else "I"
        self._log(f"SPAWN {time.time_ns()} pid={proc.pid} argv={' '.join(tokens)}\n".encode())
        if proc.stdout is not None:
            proc.stdout = _TeeReader(proc.stdout, f"{prefix}OUT{spawn_id}", self)
        if proc.stderr is not None:
            proc.stderr = _TeeReader(proc.stderr, f"{prefix}ERR{spawn_id}", self)
        if proc.stdin is not None:
            proc.stdin = _TeeWriter(proc.stdin, f"{prefix}IN{spawn_id}", self)
        if klass == "identity" and proc.stdin is None and not proc.text_mode:
            self._capture_identity_communicate(proc)

    @staticmethod
    def _capture_identity_communicate(proc):
        """Mirror binary identity probe output even when communicate reads the fd."""
        communicate = proc.communicate
        readers = {"stdout": proc.stdout, "stderr": proc.stderr}
        seen = {"stdout": 0, "stderr": 0}

        def record(stdout, stderr):
            for name, data in (("stdout", stdout), ("stderr", stderr)):
                reader = readers[name]
                if reader is not None and data is not None and len(data) > seen[name]:
                    reader._record(data[seen[name]:])
                    seen[name] = len(data)

        def capture(input=None, timeout=None):
            # POSIX communicate uses a selector and os.read rather than stream.read.
            # Let Popen own the real binary pipes and record its actual output.
            for name, reader in readers.items():
                if reader is not None:
                    setattr(proc, name, reader._stream)
            try:
                output = communicate(input=input, timeout=timeout)
            except subprocess.TimeoutExpired as exc:
                record(exc.output, exc.stderr)
                raise
            else:
                record(*output)
                return output
            finally:
                for name, reader in readers.items():
                    if reader is not None:
                        setattr(proc, name, reader)
                        if reader._stream.closed:
                            reader._record_close()

        proc.communicate = capture

    def install(self) -> PeerFrameTee:
        """Patch `subprocess.Popen` in this process. Refused if a tee is already active."""
        if self.is_installed:
            raise RuntimeError("peer frame tee is already installed on this handle")
        if _ACTIVE_TEE is not None and _ACTIVE_TEE.is_installed:
            raise RuntimeError(
                "another peer frame tee is active; uninstall it first "
                f"({_ACTIVE_TEE.path})")
        self._orig_popen = subprocess.Popen

        def _tee_popen(argv, *args, **kwargs):
            proc = self._orig_popen(argv, *args, **kwargs)
            self._capture(proc, argv)
            return proc

        subprocess.Popen = _tee_popen
        return self

    def uninstall(self) -> None:
        """Restore the original `subprocess.Popen` and close the log file."""
        global _ACTIVE_TEE
        if self._orig_popen is not None:
            subprocess.Popen = self._orig_popen
            self._orig_popen = None
        if not self._file.closed:
            self._file.close()
        if _ACTIVE_TEE is self:
            _ACTIVE_TEE = None

    def __enter__(self) -> Self:
        if not self.is_installed:
            self.install()
        return self

    def __exit__(self, exc_type, value, tb) -> None:
        self.uninstall()


def install_peer_tee(output_path, *, include_identity_process: bool = False,
                     peer_module: str = DEFAULT_PEER_MODULE) -> PeerFrameTee:
    """Install the window-side peer frame tee and return its handle.

    Wraps `subprocess.Popen` in the calling process so that every subsequent spawn of the
    long-lived peer (argv contains `peer_module` and `--host-config`) has its
    stdin/stdout/stderr mirrored, with nanosecond-stamped markers, into `output_path`.

    The identity/publication probes (`peer_module` argv without `--host-config`, e.g.
    `--workspace-identity` / `--export-schema` under `subprocess.run(capture_output=True)`)
    are **not** wrapped by default — the R81 attempt-0 lesson; pass
    `include_identity_process=True` to also capture them under `I*` tags (they emit
    unframed JSON).

    Opt-in only: this is a diagnostics harness for window scripts. Product code must not
    call it; the companion test enforces that no product module imports this module.
    """
    global _ACTIVE_TEE
    if _ACTIVE_TEE is not None and _ACTIVE_TEE.is_installed:
        raise RuntimeError(
            "another peer frame tee is active; uninstall it first "
            f"({_ACTIVE_TEE.path})")
    tee = PeerFrameTee(output_path, include_identity_process=include_identity_process,
                       peer_module=peer_module)
    tee.install()
    _ACTIVE_TEE = tee
    return tee


def summarize_peer_frames(path) -> dict:
    """Parse a tee capture file back into a per-stream summary (pure function of the file).

    Returns a dict with:

    - ``file`` — the parsed path;
    - ``spawns`` / ``spawn_list`` — count and records of `SPAWN` markers
      (`spawn_id`, `pid`, `argv`, and a `class` inferred from `--host-config`);
    - ``streams`` — per tag: ``bytes``, ``closed``; for framed `IN`/`OUT` streams also
      ``frames``, ``last_frames`` (R81-shaped small dicts: dir/op/rid/event) and
      ``tail_incomplete_bytes``; identity captures (`I*` tags) stay byte-only because they
      carry unframed JSON;
    - on a malformed tail: ``unparsed_at`` + ``tail_hex``; on an unreadable file: ``error``.

    Works on any file written by this module **and** on the original R81 captures
    (byte-compatible marker format), so a run's tee file can be re-analyzed offline.
    """
    raw_path = Path(path)
    summary: dict = {"file": str(raw_path), "spawns": 0, "spawn_list": [], "streams": {}}
    try:
        buf = raw_path.read_bytes()
    except OSError as exc:
        summary["error"] = f"{type(exc).__name__}: {exc}"
        return summary
    streams: dict = {}
    spawn_list: list[dict] = []
    pos = 0
    while pos < len(buf):
        m = _MARKER_RE.match(buf, pos)
        if not m:
            summary["unparsed_at"] = pos
            summary["tail_hex"] = buf[pos:pos + 80].hex()
            break
        pos = m.end()
        if m.group(4):  # SPAWN <ns> pid=<pid> argv=<argv>
            argv = m.group(6).decode("utf-8", errors="replace")
            spawn_list.append({"spawn_id": len(spawn_list), "pid": int(m.group(5)),
                               "argv": argv,
                               "class": "peer" if "--host-config" in argv.split()
                               else "identity"})
            continue
        if m.group(7):  # <TAG>-CLOSE <ns>
            streams.setdefault(m.group(7).decode(), {"chunks": [], "closed": False})["closed"] = True
            continue
        tag = m.group(1).decode()
        n = int(m.group(3))
        data = buf[pos:pos + n]
        pos += n
        streams.setdefault(tag, {"chunks": [], "closed": False})["chunks"].append(data)
    summary["spawns"] = len(spawn_list)
    summary["spawn_list"] = spawn_list
    for tag, st in sorted(streams.items()):
        blob = b"".join(st["chunks"])
        info: dict = {"bytes": len(blob), "closed": st["closed"]}
        if tag.startswith(("IN", "OUT")):  # framed ABI streams only; I* stays byte-only
            frames = []
            p = 0
            while p + 4 <= len(blob):
                ln = struct.unpack(">I", blob[p:p + 4])[0]
                if ln == 0 or p + 4 + ln > len(blob):
                    break
                try:
                    doc = json.loads(blob[p + 4:p + 4 + ln].decode("utf-8"))
                    payload = doc.get("payload")
                    frames.append({"dir": doc.get("direction"), "op": doc.get("operation"),
                                   "rid": doc.get("request_id"),
                                   "event": payload.get("event")
                                   if isinstance(payload, dict) else None})
                except (AttributeError, ValueError):  # bad UTF-8 / bad JSON / non-dict doc
                    frames.append({"op": "UNPARSEABLE", "len": ln})
                p += 4 + ln
            info["frames"] = len(frames)
            info["last_frames"] = frames[-DEFAULT_LAST_FRAMES:]
            info["tail_incomplete_bytes"] = len(blob) - p
        summary["streams"][tag] = info
    return summary

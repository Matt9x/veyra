"""A10 — the peer-frame capture harness: R81-faithful, identity-safe, opt-in.

**What is under test.** `zonghe_runtime.runtime.peer_frame_capture` — the harness-level
persistence of R81's window-side tee (`r81_g10_hy4_edit_probe.py`, 2026-11-21), which is
what localized the R80/R81 `BACKEND_UNAVAILABLE` root cause from the peer's captured
frames. The claims pinned here:

1. **Capture.** With the tee installed, a long-lived peer-shaped spawn (argv contains the
   peer module **and** `--host-config`, stdin/stdout/stderr all PIPE — the exact shape
   `real_core_client_v05` spawns) has every byte of its frame exchange mirrored to disk,
   and `summarize_peer_frames` reads those bytes back as the same frames. Real pipes, real
   child process, real 4-byte length framing — no mocks of the tee itself.
2. **The R81 attempt-0 regression anchor.** The identity/publication probes
   (`veritas.zr_abi_v05 --workspace-identity` / `--export-schema`) run under
   `subprocess.run(capture_output=True)` with `stdin=DEVNULL`. Attempt-0 wrapped them and
   the identity check broke — measured on Python 3.14.0 as `communicate()` closing a
   truthy `self.stdin` wrapper whose `close()` hits the `None` underneath. The default
   tee therefore (a) never wraps a `None` stream and (b) never captures identity-shaped
   spawns; the probe's `communicate()` must complete unharmed with the tee installed.
3. **Round-trip.** Frames written -> parsed -> same frames, over a synthetic capture that
   also pins the malformed corners (truncated tail, unparseable body, garbage tail,
   `I*`-tagged unframed identity capture).
4. **Real-evidence replay.** The parser reads the actual frozen R81 capture
   (`R81-PEER-FRAMES.raw`) byte-compatibly, so old evidence stays analyzable.
5. **Opt-in discipline.** No production module imports the harness; install/uninstall
   patches and restores `subprocess.Popen` exactly; a second concurrent install is refused
   (double wrapping would duplicate every captured byte).

The tee runs in-process here by design: that is its contract. Every test that installs it
uninstalls through the `peer_tee` fixture teardown, so no test can poison another.
"""

from __future__ import annotations

import ast
import json
import pathlib
import struct
import subprocess
import sys

import pytest

from zonghe_runtime.runtime.peer_frame_capture import (
    PeerFrameTee,
    _TeeReader,
    _TeeWriter,
    install_peer_tee,
    summarize_peer_frames,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
MODULE_NAME = "peer_frame_capture"
#: The frozen R81 evidence this module was extracted from (byte-compatible marker format).
R81_CAPTURE = (REPO_ROOT / "outputs" / "g01-g22-20261103" / "r81-window-20261121"
               / "R81-PEER-FRAMES.raw")

#: `peer_module` used by the controlled fake-peer tests: a substring of the helper's
#: filename, so classification exercises the same marker-matching rule as
#: `veritas.zr_abi_v05` without needing a real Core checkout.
FAKE_PEER_MARKER = "fake_peer_child"

FAKE_PEER_CHILD = """\
import json, struct, sys


def read_frame():
    header = sys.stdin.buffer.read(4)
    if len(header) < 4:
        return None
    (length,) = struct.unpack(">I", header)
    return json.loads(sys.stdin.buffer.read(length).decode("utf-8"))


def write_frame(doc):
    body = json.dumps(doc).encode("utf-8")
    sys.stdout.buffer.write(struct.pack(">I", len(body)) + body)
    sys.stdout.buffer.flush()


request = read_frame()
write_frame({"direction": "response", "request_id": request["request_id"],
             "operation": "handshake", "payload": {"event": "HELLO"}})
request2 = read_frame()
write_frame({"direction": "response", "request_id": request2["request_id"],
             "operation": "settle", "payload": {"event": "DONE"}})
"""

REQUEST_1 = {"direction": "request", "request_id": "r-1", "operation": "handshake", "payload": {}}
REQUEST_2 = {"direction": "request", "request_id": "r-2", "operation": "settle", "payload": {}}


def _frame(doc: dict) -> bytes:
    body = json.dumps(doc).encode("utf-8")
    return struct.pack(">I", len(body)) + body


def _write_fake_peer(tmp_path: pathlib.Path) -> pathlib.Path:
    helper = tmp_path / f"{FAKE_PEER_MARKER}.py"
    helper.write_text(FAKE_PEER_CHILD, encoding="utf-8")
    return helper


@pytest.fixture
def peer_tee(tmp_path):
    """Install factory that always uninstalls, so a failing test cannot poison the suite."""
    installed: list[PeerFrameTee] = []

    def _install(**kwargs) -> PeerFrameTee:
        tee = install_peer_tee(tmp_path / f"frames-{len(installed)}.raw", **kwargs)
        installed.append(tee)
        return tee

    yield _install
    for tee in installed:
        tee.uninstall()


# ======================================================================================
# 1. Capture: a real frame exchange over real pipes, mirrored byte-exactly.
# ======================================================================================


def test_tee_captures_long_lived_peer_frame_exchange(tmp_path, peer_tee) -> None:
    helper = _write_fake_peer(tmp_path)
    frames_raw = tmp_path / "frames-0.raw"
    tee = peer_tee(peer_module=FAKE_PEER_MARKER)

    proc = subprocess.Popen(
        [sys.executable, "-B", str(helper), "--host-config", str(tmp_path / "host.json")],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        proc.stdin.write(_frame(REQUEST_1))
        proc.stdin.flush()
        header = proc.stdout.read(4)
        (length,) = struct.unpack(">I", header)
        resp1 = json.loads(proc.stdout.read(length).decode("utf-8"))
        proc.stdin.write(_frame(REQUEST_2))
        proc.stdin.flush()
        header2 = proc.stdout.read(4)
        (length2,) = struct.unpack(">I", header2)
        resp2 = json.loads(proc.stdout.read(length2).decode("utf-8"))
    finally:
        proc.stdin.close()
        proc.stdout.close()
        proc.stderr.close()
        proc.wait(timeout=60)
    tee.uninstall()

    assert proc.returncode == 0
    assert resp1["operation"] == "handshake" and resp2["operation"] == "settle"
    assert tee.errors == []
    assert tee.spawns == [{"spawn_id": 0, "pid": proc.pid,
                           "argv": f"{sys.executable} -B {helper} --host-config {tmp_path / 'host.json'}",
                           "class": "peer"}]

    summary = summarize_peer_frames(frames_raw)
    assert summary["spawns"] == 1
    assert summary["spawn_list"][0]["class"] == "peer"
    assert "unparsed_at" not in summary
    in0 = summary["streams"]["IN0"]
    out0 = summary["streams"]["OUT0"]
    # The captured bytes are the exact frames that crossed the pipes, in order.
    assert in0["bytes"] == len(_frame(REQUEST_1) + _frame(REQUEST_2))
    assert out0["bytes"] == len(_frame(resp1) + _frame(resp2))
    assert in0["frames"] == 2 and out0["frames"] == 2
    assert [f["op"] for f in in0["last_frames"]] == ["handshake", "settle"]
    assert [f["op"] for f in out0["last_frames"]] == ["handshake", "settle"]
    assert [f["rid"] for f in in0["last_frames"]] == ["r-1", "r-2"]
    assert in0["last_frames"][0]["event"] is None  # request payloads are empty dicts
    assert out0["last_frames"][1]["event"] == "DONE"
    assert in0["tail_incomplete_bytes"] == 0 and out0["tail_incomplete_bytes"] == 0
    assert in0["closed"] is True and out0["closed"] is True


# ======================================================================================
# 2. The R81 attempt-0 regression anchor: identity probes stay untouched and alive.
# ======================================================================================


def test_identity_process_communicate_survives_default_tee(tmp_path, peer_tee) -> None:
    """R81 attempt-0: wrapping the `subprocess.run(capture_output=True)` identity probe
    broke the Core identity check. With the default tee it must complete, unharmed and
    uncaptured — and a DEVNULL spawn must keep its `None` streams (never wrapped)."""
    frames_raw = tmp_path / "frames-0.raw"
    peer_tee()  # default peer_module = veritas.zr_abi_v05, include_identity_process=False

    probe = subprocess.run(
        [sys.executable, "-B", "-c",
         "import pathlib; print('veritas.zr_abi_v05 identity-ok')"],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)
    assert probe.returncode == 0
    assert b"identity-ok" in probe.stdout

    devnull_proc = subprocess.Popen(
        [sys.executable, "-B", "-c", "import sys; sys.exit(0)"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # The measured attempt-0 defect shape: a wrapped None stdin becomes a truthy object
    # that communicate()'s finally closes -> AttributeError. The tee must not touch them.
    assert devnull_proc.stdin is None
    assert devnull_proc.stdout is None
    assert devnull_proc.stderr is None
    devnull_proc.wait(timeout=60)
    assert devnull_proc.returncode == 0

    # Nothing was captured: the identity probe never matched the peer gate.
    summary = summarize_peer_frames(frames_raw)
    assert summary["spawns"] == 0
    assert summary["streams"] == {}


def test_identity_capture_requires_explicit_opt_in(tmp_path, peer_tee) -> None:
    """include_identity_process=True captures the identity probe under I* tags — and the
    probe still completes, because the None-guards are unconditional in the wrapper."""
    frames_raw = tmp_path / "frames-0.raw"
    tee = peer_tee(include_identity_process=True)

    probe = subprocess.run(
        [sys.executable, "-B", "-c",
         "import sys; sys.stdout.buffer.write(b'veritas.zr_abi_v05 identity-ok\\n'); "
         "sys.stderr.buffer.write(b'fixture stderr\\n')"],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)
    assert probe.returncode == 0
    assert probe.stdout == b"veritas.zr_abi_v05 identity-ok\n"
    assert probe.stderr == b"fixture stderr\n"
    tee.uninstall()

    assert len(tee.spawns) == 1
    assert tee.spawns[0]["class"] == "identity"
    summary = summarize_peer_frames(frames_raw)
    iout = summary["streams"]["IOUT0"]
    assert iout["bytes"] == len(probe.stdout)
    assert iout["closed"] is True
    assert summary["streams"]["IERR0"] == {"bytes": len(probe.stderr), "closed": True}
    capture = frames_raw.read_bytes()
    assert capture.count(probe.stdout) == capture.count(probe.stderr) == 1
    # Identity probes emit unframed JSON; the parser must not pretend they are framed.
    assert "frames" not in iout
    assert summary["spawn_list"][0]["class"] == "identity"


def test_classification_matches_real_core_client_spawn_shapes(tmp_path) -> None:
    """The gate, unit-pinned on the exact argv shapes `real_core_client_v05` uses."""
    tee = PeerFrameTee(tmp_path / "classify.raw")
    peer_argv = [sys.executable, "-B", "-m", "veritas.zr_abi_v05",
                 "--meta-root", "m", "--host-config", "h.json"]
    probe_argv = [sys.executable, "-B", "-c",
                  "import pathlib,veritas.zr_abi_v05 as p;print(pathlib.Path(p.__file__))"]
    publication_argv = [sys.executable, "-B", "-m", "veritas.zr_abi_v05", "--export-schema"]
    workspace_identity_argv = [sys.executable, "-B", "-m", "veritas.zr_abi_v05",
                               "--workspace-identity", "w"]
    assert tee._classify(peer_argv) == "peer"
    assert tee._classify(probe_argv) is None
    assert tee._classify(publication_argv) is None
    assert tee._classify(workspace_identity_argv) is None

    opt_in = PeerFrameTee(tmp_path / "classify2.raw", include_identity_process=True)
    assert opt_in._classify(workspace_identity_argv) == "identity"
    assert opt_in._classify([sys.executable, "-B", "-c", "print('x')"]) is None
    assert opt_in._classify(["python", "-m", "tool_runner"]) is None


# ======================================================================================
# 3. Parser round-trip on a synthetic capture, including the malformed corners.
# ======================================================================================


def test_summarize_roundtrips_synthetic_capture(tmp_path) -> None:
    capture = tmp_path / "synthetic.raw"
    good1 = _frame({"direction": "request", "request_id": "rq-1", "operation": "handshake",
                    "payload": {"event": "HELLO"}})
    good2 = _frame({"direction": "request", "request_id": "rq-2", "operation": "view",
                    "payload": None})
    bad = struct.pack(">I", 7) + b"notjson"  # a framed body that is not JSON
    truncated = struct.pack(">I", 16) + b"only-9-bytes"  # declared 16, body 12 -> incomplete
    blob_in = good1 + good2 + bad + truncated
    blob_out = good1
    content = (
        b"SPAWN 111 pid=4242 argv=py -m veritas.zr_abi_v05 --meta-root m --host-config h.json\n"
        + b"IN0 222 n=" + str(len(blob_in)).encode() + b"\n" + blob_in
        + b"OUT0 333 n=" + str(len(blob_out)).encode() + b"\n" + blob_out
        + b"ERR0 444 n=5\noops!"
        + b"OUT0-CLOSE 555\n"
        + b"IN0-CLOSE 666\n"
        + b"ERR0-CLOSE 777\n"
        + b"SPAWN 888 pid=99 argv=py -m veritas.zr_abi_v05 --workspace-identity ws\n"
        + b"IOUT0 999 n=15\n" + b'{"json": true}\n'
        + b"IOUT0-CLOSE 1010\n"
    )
    capture.write_bytes(content)

    s = summarize_peer_frames(capture)
    assert s["spawns"] == 2
    assert s["spawn_list"][0] == {"spawn_id": 0, "pid": 4242,
                                  "argv": "py -m veritas.zr_abi_v05 --meta-root m --host-config h.json",
                                  "class": "peer"}
    assert s["spawn_list"][1]["pid"] == 99
    assert s["spawn_list"][1]["class"] == "identity"
    assert "unparsed_at" not in s

    in0 = s["streams"]["IN0"]
    assert in0["bytes"] == len(blob_in) and in0["closed"] is True
    assert in0["frames"] == 3
    assert [f["op"] for f in in0["last_frames"]] == ["handshake", "view", "UNPARSEABLE"]
    assert [f["rid"] for f in in0["last_frames"][:2]] == ["rq-1", "rq-2"]
    assert in0["last_frames"][0]["event"] == "HELLO"
    assert in0["last_frames"][2] == {"op": "UNPARSEABLE", "len": 7}
    assert in0["tail_incomplete_bytes"] == len(truncated)

    out0 = s["streams"]["OUT0"]
    assert out0["bytes"] == len(good1) and out0["frames"] == 1 and out0["closed"] is True
    err0 = s["streams"]["ERR0"]
    assert err0["bytes"] == 5 and err0["closed"] is True and "frames" not in err0
    iout = s["streams"]["IOUT0"]
    assert iout["bytes"] == 15 and iout["closed"] is True and "frames" not in iout


def test_summarize_reports_unparsed_garbage_tail(tmp_path) -> None:
    capture = tmp_path / "garbage.raw"
    prefix = b"IN0 1 n=2\nok"
    capture.write_bytes(prefix + b"GARBAGE-BYTES")
    s = summarize_peer_frames(capture)
    assert s["unparsed_at"] == len(prefix)
    assert s["tail_hex"] == b"GARBAGE-BYTES".hex()


def test_summarize_missing_file_reports_error(tmp_path) -> None:
    s = summarize_peer_frames(tmp_path / "absent.raw")
    assert "error" in s
    assert "FileNotFoundError" in s["error"]


# ======================================================================================
# 4. Real-evidence replay: the frozen R81 capture stays parseable.
# ======================================================================================


@pytest.mark.skipif(not R81_CAPTURE.exists(),
                    reason="R81 capture (frozen R81 evidence) not present in this checkout")
def test_parser_replays_the_real_r81_capture() -> None:
    s = summarize_peer_frames(R81_CAPTURE)
    assert s["spawns"] == 1
    assert s["spawn_list"][0]["class"] == "peer"
    assert "veritas.zr_abi_v05" in s["spawn_list"][0]["argv"]
    assert "--host-config" in s["spawn_list"][0]["argv"].split()
    assert "unparsed_at" not in s, f"R81 capture no longer parses: {s.get('tail_hex')}"
    in0 = s["streams"]["IN0"]
    out0 = s["streams"]["OUT0"]
    # The frozen file's measured facts (R81, 2026-11-21): one spawn, 27 framed requests in,
    # 27 framed responses out, no incomplete tails.
    assert in0["frames"] == 27 and out0["frames"] == 27
    assert in0["bytes"] == 12168 and out0["bytes"] == 22566
    assert in0["tail_incomplete_bytes"] == 0 and out0["tail_incomplete_bytes"] == 0
    assert in0["closed"] is True and out0["closed"] is True


# ======================================================================================
# 5. Opt-in discipline: exact patching, no product imports, no double install.
# ======================================================================================


def test_tee_install_patches_and_uninstall_restores_popen(tmp_path, peer_tee) -> None:
    original = subprocess.Popen
    tee = peer_tee(peer_module=FAKE_PEER_MARKER)
    assert subprocess.Popen is not original
    with pytest.raises(RuntimeError, match="peer frame tee"):
        install_peer_tee(tmp_path / "second.raw")  # double install -> double wrap -> refused
    # Non-peer spawns pass through untouched while the tee is installed.
    probe = subprocess.run([sys.executable, "-B", "-c", "print('tool-ok')"],
                           capture_output=True, timeout=60, check=False)
    assert probe.returncode == 0 and b"tool-ok" in probe.stdout
    assert tee.spawns == []
    tee.uninstall()
    assert subprocess.Popen is original


def test_no_production_module_imports_the_capture_harness() -> None:
    """The tee is a window-script tool, mounted by explicit import only. This control is
    what keeps it opt-in: if any product module ever imports it, the tee is no longer
    diagnostics and this file must be revisited."""
    offenders: list[str] = []
    for path in sorted((REPO_ROOT / "src" / "zonghe_runtime").rglob("*.py")):
        if path.name == f"{MODULE_NAME}.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            for name in names:
                if MODULE_NAME in name:
                    offenders.append(f"{path.relative_to(REPO_ROOT)}:{node.lineno} imports {name}")
    assert not offenders, (
        "production modules must not import the opt-in peer frame capture harness:\n  "
        + "\n  ".join(offenders)
    )


def test_tee_streams_delegate_fileno_and_close(tmp_path) -> None:
    """The R81 shape, white-box: fileno/readable/writable delegate, data and CLOSE markers
    land in the log, and the underlying stream is closed exactly once."""
    frames_raw = tmp_path / "frames.raw"
    tee = PeerFrameTee(frames_raw)

    readable = tmp_path / "in.bin"
    readable.write_bytes(b"ABCD")
    with open(readable, "rb") as underlying:
        reader = _TeeReader(underlying, "OUT0", tee)
        assert reader.fileno() == underlying.fileno()
        assert reader.readable() is True
        assert reader.read(2) == b"AB"
        assert reader.read() == b"CD"
        assert reader.read() == b""  # EOF is not logged (R81 rule: no zero-length markers)
        reader.close()
        assert underlying.closed

    target = tmp_path / "out.bin"
    with open(target, "wb", buffering=0) as underlying:
        writer = _TeeWriter(underlying, "IN0", tee)
        assert writer.fileno() == underlying.fileno()
        assert writer.writable() is True
        assert writer.write(b"xyz") == 3
        writer.flush()
        writer.close()
        assert underlying.closed
    assert target.read_bytes() == b"xyz"

    summary = summarize_peer_frames(frames_raw)
    assert summary["streams"]["OUT0"]["bytes"] == 4
    assert summary["streams"]["OUT0"]["closed"] is True
    assert summary["streams"]["IN0"]["bytes"] == 3
    assert summary["streams"]["IN0"]["closed"] is True
    assert tee.errors == []

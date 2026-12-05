"""The in-child SDK for run_code (ADR-0064, F6 increment 2).

Injected ahead of the model-written code by the run_code tool. The model
code calls ``tools.call(name, args)``; this bootstrap writes one framed
JSON request to the parent and blocks until the parent answers.
The PARENT owns every decision (authorize) and every execution (a v1
tool); this file is a telephone, not a brain. Read-only tools only: the
parent refuses everything else, because a settled, journal-bearing side
effect cannot honestly happen from inside a computation subprocess.

Channel discovery -- why stdio and not a raw handle pair (ADR-0064):
the first implementation handed the child two raw OS handles over the
environment. On Windows, ``subprocess.Popen(close_fds=True)`` does NOT
let a non-std handle through -- measured: an inheritable ``os.pipe`` end
(and ``SetHandleInformation(HANDLE_FLAG_INHERIT)``, and a bare CRT fd
number) all arrive as EBADF in the child. ``close_fds=False`` would leak
unrelated handles, so it is not an option. The child's own stdin/stdout
ARE inherited under ``close_fds=True``, so the channel rides those.

Two wires, two owners (this is the part that has to be exactly right):

  * ``_CHANNEL_OUT`` / ``_CHANNEL_IN`` are the protocol wires. They are
    captured at import time and NOTHING else may write to or read from
    them.
  * the model's ``sys.stdout`` / ``sys.stdin`` are replaced BEFORE user
    code runs, so the model cannot reach the protocol at all. Model
    output is relayed by this SDK inside its own frames, which means a
    model that prints a frame-shaped line is just printing text -- it
    cannot forge a tool call. (Measured: with a shared stdout and no
    relay, a model printing the sentinel caused the parent to execute a
    real tool the child never asked for.) Model reads of stdin return ""
    immediately, which is the stdin semantics increment 1 promised.
"""

from __future__ import annotations

import io
import json
import sys


READ_ONLY_TOOLS = frozenset({"read_file", "list_files", "search", "list_tree", "git_status", "git_diff"})

# The protocol tag. The parent routes on it, but the model never writes to
# the wire it appears on, so the tag is a transport detail rather than a
# secret the model is trusted to keep.
FRAME = "\x01sdk "

# The protocol wires. Bound by activate() in the child; in the parent they
# are never used (the parent only reads FRAME and imports nothing else).
_CHANNEL_OUT = sys.stdout
_CHANNEL_IN = sys.stdin


def _emit(payload: dict) -> None:
    """Write one protocol frame to the parent and flush it immediately."""
    _CHANNEL_OUT.write(FRAME + json.dumps(payload, separators=(",", ":")) + "\n")
    _CHANNEL_OUT.flush()


def _readline() -> str:
    """One response line from the parent, or "" when the channel closed."""
    line = _CHANNEL_IN.readline()
    return line if line else ""


def call(name, args=None):
    """One tool call through the parent boundary. Synchronous, one at a time.

    The request is ALWAYS forwarded: the parent is the decision point and the
    place where a refusal is recorded (``tool_callbacks`` gains
    ``{"tool": name, "refused": True}``). ``READ_ONLY_TOOLS`` is the child's
    own fast local mirror of the parent's rule -- a courtesy that lets the
    model fail without a round trip, never an authority.
    """
    _emit({"call": str(name), "arguments": dict(args or {})})
    line = _readline()
    if not line:
        raise RuntimeError("the parent closed the callback channel")
    try:
        response = json.loads(line)
    except ValueError as exc:
        raise RuntimeError("malformed response from the parent: %s" % (exc,))
    if response.get("error"):
        raise RuntimeError("tool call failed: %s" % (response.get("error"),))
    return response.get("result")


class _ToolsNamespace:
    call = staticmethod(call)


class _ModelOutput(io.TextIOBase):
    """The model's stdout. Collected here, relayed by the SDK.

    Deliberately not a passthrough to the protocol wire: if the model could
    write to the wire, a printed frame-shaped line would be indistinguishable
    from a real request.
    """

    def __init__(self) -> None:
        super().__init__()
        self._buffer: list[str] = []

    def writable(self) -> bool:
        return True

    def write(self, text: str) -> int:
        if not isinstance(text, str):
            text = str(text)
        self._buffer.append(text)
        self._relay_whole_lines()
        return len(text)

    def flush(self) -> None:
        return None

    def _relay_whole_lines(self) -> None:
        """Forward completed lines to the parent as model-output frames."""
        while True:
            joined = "".join(self._buffer)
            index = joined.find("\n")
            if index < 0:
                self._buffer = [joined]
                return
            line, rest = joined[: index + 1], joined[index + 1 :]
            self._buffer = [rest]
            _emit({"out": line})

    def drain(self) -> None:
        """Relay whatever is left at the end (a trailing line without \\n)."""
        joined = "".join(self._buffer)
        self._buffer = []
        if joined:
            _emit({"out": joined})


_MODEL_OUT = _ModelOutput()


def activate() -> None:
    """Take the protocol wires for the SDK and move the model off them.

    Called by the generated child bootstrap, never at import time: the
    parent imports this module as well, and an import-time detach would
    replace the HOST process's stdout with the model-output relay.
    """
    sys.stdout = _MODEL_OUT
    sys.stdin = io.StringIO("")


def relay_pending_output() -> None:
    """Flush any part of a trailing model line still held in the buffer."""
    _MODEL_OUT.drain()


sys.modules.setdefault("tools", _ToolsNamespace())

# NOTE: importing this module must stay side-effect free. The parent imports
# it too (for FRAME), so anything that runs at import time runs in the host
# process as well -- an earlier revision detached sys.stdout here and
# hijacked the parent's own console. The child bootstrap calls activate()
# explicitly instead.

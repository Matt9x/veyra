"""A cancellable variant of run_bounded (ADR-0055 G3 increment 2).

``run_bounded`` is a frozen primitive: its isolation ordering (job BEFORE
any instruction), its timeout kill, and its return shape are pinned by
tests that the whole product leans on. Cooperative cancellation needs a
poll loop with a cancel predicate, and bolting one into run_bounded would
ask the frozen primitive to carry a new failure mode. So this module adds
a SIBLING: same spawn discipline, same job handling, plus

    cancel_predicate() -> bool   polled every ``poll_interval_s`` while the
                                 child runs; True means "kill the tree and
                                 return, the operator ended it"

The result records WHICH kind of stop happened (``cancelled`` vs
``timed_out``) so the caller can classify honestly: a cancelled command
may have landed side effects (SideEffectOutcome.UNKNOWN) -- the same
before/mid-flight distinction the DSH AbortSignal contract draws, applied
at the only boundary a subprocess has.

Output capture uses reader threads into queues (communicate() blocks and
cannot be polled). Encoding discipline matches run_bounded.
"""

from __future__ import annotations

import queue
import subprocess
import threading
import time
from typing import Any, Callable

from . import process_tree
from .subprocess_util import CompletedLike, no_workspace_bytecode,current_started_observer,notify_started_process


class CancelledCompletedLike(CompletedLike):
    """A CompletedLike that knows the operator cancelled it (G3 increment 2)."""

    def __init__(self, base: CompletedLike):
        super().__init__(base.args, base.returncode, base.stdout, base.stderr, base.timed_out)
        self.cancelled: bool = False


def run_bounded_cancellable(
    argv: list[str],
    *,
    cancel_predicate: Callable[[], bool],
    cwd: str | None = None,
    timeout_s: float | None = None,
    env: dict[str, str] | None = None,
    stdin_devnull: bool = False,
    isolate: bool = False,
    poll_interval_s: float = 0.5,
) -> CompletedLike:
    """Run `argv` under the run_bounded discipline, plus a cancel poll.

    Kill ordering and job discipline are identical to run_bounded: the job
    (when isolation is required) is created and assigned BEFORE the child
    runs a single instruction, and a refusal to isolate never degrades to an
    unisolated child.
    """
    observer=current_started_observer()
    if observer is not None:isolate=True
    popen_kwargs: dict[str, Any] = {
        "cwd": cwd,
        "env": no_workspace_bytecode(env),
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "strict" if observer is not None else "replace",
        "shell": False,
    }
    if stdin_devnull:
        popen_kwargs["stdin"] = subprocess.DEVNULL

    job = process_tree.create_job_object() if isolate else None
    if job is not None:
        popen_kwargs["creationflags"] = process_tree.CREATE_SUSPENDED

    try:
        process = subprocess.Popen(argv, **popen_kwargs)
    except BaseException:
        if job is not None:
            job.close()
        raise

    if job is not None:
        try:
            job.assign(process.pid)
            process_tree.resume_process(process.pid)
        except BaseException:
            process.kill()
            try:
                process.wait(timeout=5)
            except Exception:  # noqa: BLE001
                pass
            job.close()
            raise

    # reader threads: collect output while the poll loop runs
    try:notify_started_process(observer,process,job)
    except BaseException:
        if job is not None:job.close()
        raise
    out_q: queue.Queue[str] = queue.Queue()
    err_q: queue.Queue[str] = queue.Queue()
    decode_errors=[]
    def _pump(stream, target: queue.Queue) -> None:
        try:
            for line in stream:
                target.put(line)
        except Exception as exc: # ordinary calls retain the previous dead-pipe behavior
            if observer is not None:decode_errors.append(exc)
    out_thread = threading.Thread(target=_pump, args=(process.stdout, out_q), daemon=True)
    err_thread = threading.Thread(target=_pump, args=(process.stderr, err_q), daemon=True)
    out_thread.start()
    err_thread.start()

    started = time.monotonic()
    timed_out = False
    cancelled = False
    # A grace window before the first cancel check: a child that exits within
    # one poll interval is NEVER reported cancelled -- the operator's request
    # cannot race a result that already exists.
    cancel_grace_until = started + poll_interval_s
    while True:
        code = process.poll()
        if code is not None:
            break
        elapsed = time.monotonic() - started
        if timeout_s is not None and elapsed >= timeout_s:
            timed_out = True
            break
        if time.monotonic() >= cancel_grace_until:
            try:
                if cancel_predicate():
                    cancelled = True
                    break
            except Exception:  # noqa: BLE001 - a broken predicate must not strand the child
                pass
        time.sleep(poll_interval_s)

    if timed_out or cancelled:
        if job is not None:
            job.terminate()
        else:
            process.kill()

    try:
        process.wait(timeout=5)
    except Exception:  # noqa: BLE001
        pass
    # give the pumps a moment, then take what arrived (a killed child cannot
    # produce more); the pipe-close EOF also unblocks them
    deadline = time.monotonic() + 2.0
    stdout_lines: list[str] = []
    stderr_lines: list[str] = []
    def _drain(q: queue.Queue, sink: list[str]) -> None:
        while True:
            try:
                sink.append(q.get(timeout=0.1))
            except queue.Empty:
                if time.monotonic() > deadline:
                    return
    out_thread.join(timeout=1.0)
    err_thread.join(timeout=1.0)
    _drain(out_q, stdout_lines)
    _drain(err_q, stderr_lines)
    try:
        if process.stdout is not None:
            process.stdout.close()
        if process.stderr is not None:
            process.stderr.close()
    except Exception:  # noqa: BLE001
        pass

    returncode = process.returncode if process.returncode is not None else -1
    result = CancelledCompletedLike(CompletedLike(argv, returncode, "".join(stdout_lines), "".join(stderr_lines), timed_out))
    result.cancelled = cancelled
    if job is not None:
        job.close()
    if observer is not None and decode_errors:raise ValueError('Declared capture is not complete strict UTF-8')
    return result

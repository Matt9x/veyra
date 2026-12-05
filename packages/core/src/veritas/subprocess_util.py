"""Bounded subprocess execution.

`subprocess.run(..., timeout=...)` can hang after the timeout fires: it kills the
child and then re-enters `communicate()`, which blocks forever if the pipes were
inherited by a grandchild process. On Windows this has been observed to hang
indefinitely, which silently stalls a whole benchmark run.

`run_bounded()` uses Popen + wait(timeout) + kill and drains the pipes after the
child is dead, so a timeout always returns.

P1-2 adds opt-in process-tree isolation (`isolate=True`): the child is created
suspended, assigned to an anonymous Job Object with `KILL_ON_JOB_CLOSE`, and
only then resumed, so on timeout the *whole tree* is terminated instead of just
the direct child.  `isolate=False` -- the default, and what every existing
caller gets -- is byte-for-byte the previous behaviour.  If isolation is
requested and cannot be established, `run_bounded` raises
`ProcessTreeIsolationError`; it never falls back to running the child
unisolated ("失败不降级为全权限").

Post-hoc probes (WP-02b)
------------------------
`run_bounded` reports what happened *to* a command -- its exit code, whether it
was killed on a timeout. It cannot report what the command *did*. For a command
killed on timeout, or one whose stdin was closed, those are different questions
and the answer to the first one does not imply the answer to the second:

    a command that wrote its file and then hung has timed_out=True and landed.
    a command that hung before writing has timed_out=True and did not land.

So `timed_out` alone cannot decide whether a side effect happened. A **probe** is a
second, read-only command run after the fact whose exit code answers exactly that
question. The API has three parts, matching how the evidence is produced:

    CommandProbe        the specification -- what to run, and how to read the answer
    run_probe()         execution -- runs it, closed stdin, bounded timeout
    ProbeObservation    the verdict -- landed / not_landed / OUTCOME_UNKNOWN, with the
                        raw observation attached so the verdict is auditable

An undecidable answer is a first-class result, never a default. A probe that times
out, or whose exit code is in neither the landed nor the not-landed set, produces
`OUTCOME_UNKNOWN`; the caller must not read that as success.
"""

from __future__ import annotations

import os
import subprocess
import sys
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Callable

from . import process_tree

_started_observer=ContextVar('declared_process_observer',default=None)

def current_started_observer():return _started_observer.get()

def notify_started_process(observer,process,job):
    if observer is None:return
    try:observer(process,job)
    except BaseException:
        if job is not None:job.terminate()
        else:process.kill()
        process.wait(timeout=5)
        raise

@contextmanager
def observe_started_process(callback):
    """Core-declared execution only; ordinary calls retain their defaults."""
    token=_started_observer.set(callback)
    try:yield
    finally:_started_observer.reset(token)

VERDICT_LANDED = "landed"
VERDICT_NOT_LANDED = "not_landed"
# Deliberately the same string as recovery.OUTCOME_UNKNOWN: settlement will compare
# verdicts across both modules, and two spellings of "we do not know" is how an
# unknown gets silently read as a no. tests/levels/l1_wp02b_command_probe.py asserts
# they stay equal.
VERDICT_OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"

DEFAULT_PROBE_TIMEOUT_S = 30.0


class ProbeNotReadOnlyError(RuntimeError):
    """A probe that is not declared read-only was submitted.

    Probes run during settlement, i.e. while the system is deciding what actually
    happened. A probe that changes state would corrupt the very evidence it is
    collecting, so this is refused rather than warned about.
    """


@dataclass(frozen=True)
class CommandProbe:
    """The specification of a post-hoc observation.

    `landed_exit_codes` and `not_landed_exit_codes` must be disjoint and non-empty:
    an ambiguous specification is a bug in the caller, and it is cheaper to refuse it
    here than to explain later why a settlement was decided by an accident.
    """

    name: str
    argv: list[str]
    cwd: str | None = None
    env: dict[str, str] | None = None
    landed_exit_codes: tuple[int, ...] = (0,)
    not_landed_exit_codes: tuple[int, ...] = (1,)
    timeout_s: float = DEFAULT_PROBE_TIMEOUT_S
    read_only: bool = True
    detail: str = ""

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("a probe must be named: the name is what the evidence cites")
        if not self.argv:
            raise ValueError(f"probe {self.name!r} has no argv")
        if not self.landed_exit_codes or not self.not_landed_exit_codes:
            raise ValueError(
                f"probe {self.name!r} must define both a landed and a not-landed exit code; "
                "an unanswerable question is not a probe"
            )
        overlap = set(self.landed_exit_codes) & set(self.not_landed_exit_codes)
        if overlap:
            raise ValueError(f"probe {self.name!r} maps exit code(s) {sorted(overlap)} to both answers")
        if self.timeout_s is not None and self.timeout_s <= 0:
            raise ValueError(f"probe {self.name!r} needs a positive timeout")


@dataclass(frozen=True)
class ProbeObservation:
    """What the probe answered, and the raw evidence behind it."""

    probe: str
    argv: list[str]
    verdict: str
    reason: str
    exit_code: int | None
    timed_out: bool
    stdout: str
    stderr: str

    @property
    def landed(self) -> bool:
        return self.verdict == VERDICT_LANDED

    @property
    def not_landed(self) -> bool:
        return self.verdict == VERDICT_NOT_LANDED

    @property
    def undecided(self) -> bool:
        return self.verdict == VERDICT_OUTCOME_UNKNOWN

    def to_json(self) -> dict:
        """The evidence record. Self-contained: an auditor needs nothing else."""
        return {
            "probe": self.probe,
            "argv": list(self.argv),
            "verdict": self.verdict,
            "reason": self.reason,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "stdout": self.stdout,
            "stderr": self.stderr,
        }


class CompletedLike:
    def __init__(self, args: list[str], returncode: int, stdout: str, stderr: str, timed_out: bool = False):
        self.args = args
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.timed_out = timed_out


def no_workspace_bytecode(env: dict[str, str] | None) -> dict[str, str]:
    """Force ``PYTHONDONTWRITEBYTECODE`` on for every child the harness runs.

    Why this belongs to the product and not to the tests: a declared verification
    check runs with ``cwd`` inside the user's workspace, so a plain
    ``python -m pytest`` there drops ``__pycache__/`` next to the user's files. That
    side effect is then observed by the very ownership classification the check was
    meant to inform -- ``git status`` reports ``?? __pycache__/`` and a run whose
    diff should be ``M app.py`` is no longer clean. Measured on 2026-09-19: the same
    commit was green on one interpreter and red on another, and the only difference
    was whether this variable happened to be set in the ambient shell.

    It is set, not defaulted. An ambient ``PYTHONDONTWRITEBYTECODE=0`` is exactly
    the unpinned condition that made the verdict irreproducible, and a verification
    action must not inherit its outcome from whoever last edited a profile.
    """
    payload = dict(os.environ) if env is None else dict(env)
    payload["PYTHONDONTWRITEBYTECODE"] = "1"
    return payload


def run_bounded(
    argv: list[str],
    *,
    cwd: str | None = None,
    timeout_s: float | None = None,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
    stdin_devnull: bool = False,
    isolate: bool = False,
) -> CompletedLike:
    """Run `argv`, always returning within ~timeout_s.

    On timeout the process is killed and `timed_out=True` is reported; the
    caller decides how to classify it.

    With `isolate=True` the child is placed in a Job Object before it executes a
    single instruction, so a timeout terminates the entire process tree.  If the
    job cannot be created, the child cannot be assigned to it, or the suspended
    child cannot be resumed, this raises `process_tree.ProcessTreeIsolationError`
    and no unisolated child is ever started.
    """
    observer=_started_observer.get()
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
    if observer is not None:
        # Windows text communicate decodes in hidden threads and can lose errors.
        popen_kwargs['text']=False
        popen_kwargs.pop('encoding')
        popen_kwargs.pop('errors')
    if stdin_devnull:
        popen_kwargs["stdin"] = subprocess.DEVNULL
    elif input_text is not None:
        popen_kwargs["stdin"] = subprocess.PIPE

    # Fail-closed: create the job (or raise) BEFORE any process exists, so a
    # failure here cannot leave an unisolated child behind.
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
            # The child never ran a single instruction; kill it and let the
            # caller see the failure rather than continuing unisolated.
            process.kill()
            try:
                process.wait(timeout=5)
            except Exception:  # noqa: BLE001 - the raise below is the real signal
                pass
            job.close()
            raise

    timed_out = False
    try:
        notify_started_process(observer,process,job)
        stdout, stderr = process.communicate(input=input_text.encode("utf-8") if observer is not None and input_text is not None else input_text, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        if job is not None:
            # Kills the whole tree, grandchildren included, so nothing keeps the
            # inherited pipes open and the drain below cannot block.
            job.terminate()
        else:
            process.kill()
        try:
            stdout, stderr = process.communicate(timeout=15)
        except Exception:  # noqa: BLE001 - a stubborn child must not stall the run
            try:
                process.wait(timeout=5)
            except Exception:  # noqa: BLE001
                pass
            stdout, stderr = "", ""
    finally:
        if job is not None:
            job.close()
    if observer is not None:
        stdout=stdout.decode('utf-8',errors='strict') if isinstance(stdout,bytes) else stdout
        stderr=stderr.decode('utf-8',errors='strict') if isinstance(stderr,bytes) else stderr
    return CompletedLike(argv, process.returncode if process.returncode is not None else -1, stdout or "", stderr or "", timed_out)


def start_isolated(argv: list[str], *, cwd: str | None = None, env: dict[str, str] | None = None):
    """Start a process inside its own Job Object and return WITHOUT waiting.

    ADR-0050: this is `run_bounded(isolate=True)` split at the point where the
    two differ. `run_bounded` blocks in `communicate()` and closes the job in a
    `finally`, which is correct for a one-shot command: the tree dies the moment
    the command is done.

    A BACKGROUND job needs the opposite: the caller returns immediately, and the
    job object must stay OPEN for as long as the job runs -- `KILL_ON_JOB_CLOSE`
    means closing the handle early would kill the very job we just started. So
    the job handle is returned to the caller, who owns its lifetime (the job
    registry closes it on exit/reap/shutdown).

    Returns `(process, job)` where `job` may be None when isolation is not
    supported on this platform. The suspend -> assign -> resume ordering is
    preserved exactly: the child is created suspended and only resumed after it
    belongs to the job, so no instruction can run outside it.

    Isolation failure is NOT degraded to an unisolated run (the same rule
    `run_bounded` states): the child is killed and the error propagates.
    """
    popen_kwargs: dict[str, Any] = {
        "cwd": cwd,
        "env": no_workspace_bytecode(env),
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "stdin": subprocess.DEVNULL,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "shell": False,
    }
    job = process_tree.create_job_object()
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
            except Exception:  # noqa: BLE001 - the raise below is the real signal
                pass
            job.close()
            raise
    return process, job


def run_probe(
    probe: CommandProbe,
    *,
    runner: Callable[..., CompletedLike] = run_bounded,
) -> ProbeObservation:
    """Execute a probe and turn its exit code into a verdict.

    Failures to observe are reported as `OUTCOME_UNKNOWN`, never as either answer:

    * the probe timed out          -> nothing was observed
    * the exit code is unclassified -> the spec does not cover what happened
    * the probe could not be started -> same, and `run_bounded` raising is *not*
      caught here: a probe that cannot run at all is a defect in the settlement
      path, not an observation about the workspace.

    The probe's stdin is closed. A probe that waits for input is a probe that hangs
    while the system is trying to decide what happened, so the possibility is removed
    by construction rather than by asking callers to be careful.
    """
    if not probe.read_only:
        raise ProbeNotReadOnlyError(
            f"probe {probe.name!r} is not declared read-only; a probe runs during settlement and "
            "must not change the state it is trying to observe"
        )

    completed = runner(
        probe.argv,
        cwd=probe.cwd,
        env=probe.env,
        timeout_s=probe.timeout_s,
        stdin_devnull=True,
    )

    if completed.timed_out:
        verdict, reason = (
            VERDICT_OUTCOME_UNKNOWN,
            f"the probe did not finish within {probe.timeout_s}s, so nothing was observed",
        )
    elif completed.returncode in probe.landed_exit_codes:
        verdict, reason = VERDICT_LANDED, f"exit code {completed.returncode} is in the landed set"
    elif completed.returncode in probe.not_landed_exit_codes:
        verdict, reason = (
            VERDICT_NOT_LANDED,
            f"exit code {completed.returncode} is in the not-landed set",
        )
    else:
        verdict, reason = (
            VERDICT_OUTCOME_UNKNOWN,
            f"exit code {completed.returncode} is in neither the landed nor the not-landed set",
        )

    return ProbeObservation(
        probe=probe.name,
        argv=list(probe.argv),
        verdict=verdict,
        reason=reason,
        exit_code=completed.returncode,
        timed_out=completed.timed_out,
        stdout=completed.stdout,
        stderr=completed.stderr,
    )


def file_sentinel_probe(
    path: str,
    *,
    name: str | None = None,
    cwd: str | None = None,
    timeout_s: float = DEFAULT_PROBE_TIMEOUT_S,
) -> CommandProbe:
    """The common case: landed-ness is decided by whether a sentinel file exists.

    A sentinel is used rather than a process check because a process can be gone for
    many reasons (reaped, never started, pid reused) while a file that was written
    cannot be explained away. The command should write the sentinel as its *last*
    action, so its presence means "the work finished", not "the work started".

    The path travels as an argument rather than being interpolated into the script
    source: the evidence then records the path literally, and there is no escaping
    rule for a Windows path to get wrong.
    """
    script = "import pathlib, sys\nsys.exit(0 if pathlib.Path(sys.argv[1]).exists() else 1)\n"
    return CommandProbe(
        name=name or f"sentinel:{path}",
        argv=[sys.executable, "-c", script, str(path)],
        cwd=cwd,
        timeout_s=timeout_s,
        read_only=True,
        detail=f"lands iff {path} exists",
    )

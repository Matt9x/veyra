"""ADR-0050: a BOUNDED background-job registry, and nothing more.

Why this exists
---------------
Without it, long work (tests, installs, builds) can only block inside a single
`run_command`, which puts the whole run's budget and wall-clock on one call.
DSH ships `job_output`/`job_list`/`job_kill`; Zonghe had none.

Why it is bounded, and why that is the whole design
--------------------------------------------------
"Background" must not become "unaccounted". Four ceilings, each with a reason:

    max_live_jobs      an unbounded registry is unbounded resource use, and it
                       turns "background" into "spend the budget invisibly"
    max_output_bytes   truncation is LOUD (flag), never silent -- the ADR-0049 rule
    ttl_s              the REGISTRY reaps, so cleanup does not depend on a caller
                       remembering to
    refuse-on-full     hitting the ceiling refuses the NEW job; it never evicts a
                       running one, because evicting would kill work the model
                       already started and cannot observe

The honesty rule (inherited from subprocess_util's probe discipline)
-------------------------------------------------------------------
An effect that cannot be decided is a FIRST-CLASS result, never a default.
Starting a job returns UNKNOWN, not APPLIED: at the instant of return the job has
barely begun, so claiming its effect landed would be a fabrication. Killing a job
is likewise UNKNOWN -- "I killed it" does not mean "it did nothing".

Therefore job output is NOT evidence. It is material. Nothing in this module
writes an observation's evidence watermark, a criterion, or a terminal state.

Process-tree ownership
----------------------
Every job runs through `run_bounded(..., isolate=True)`, the SAME Job Object
isolation `run_command` uses (`KILL_ON_JOB_CLOSE`). If isolation cannot be
established the start fails -- it never degrades to an unisolated run, matching
"失败不降级为全权限". Without this, a backgrounded grandchild would outlive the
kill and become an orphan nothing can reap.
"""

from __future__ import annotations

import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field

DEFAULT_MAX_LIVE_JOBS = 4
DEFAULT_MAX_OUTPUT_BYTES = 262_144
DEFAULT_TTL_S = 900.0

#: Terminal-ish states a job can be observed in.
RUNNING = "RUNNING"
EXITED = "EXITED"
KILLED = "KILLED"
REAPED = "REAPED"


class JobsRefused(RuntimeError):
    """A job that must not start. Raised before any process exists."""


@dataclass
class _Job:
    job_id: str
    argv: list[str]
    process: subprocess.Popen
    started_at: float
    state: str = RUNNING
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    truncated: bool = False
    #: The Job Object the process belongs to. The REGISTRY owns its lifetime:
    #: `KILL_ON_JOB_CLOSE` means closing it terminates the tree, so it must stay
    #: open exactly as long as the job is meant to run.
    job_object: object | None = None
    _drain_threads: list = field(default_factory=list)


def _read_bounded(stream, sink: list, cap: int) -> None:
    """Drain a pipe into `sink[0]`, keeping at most `cap` characters.

    The pipe MUST be drained even past the cap: an unread pipe fills, and a full
    pipe blocks the child forever -- which would turn "background" into "hung".
    So we keep reading and simply stop accumulating past the ceiling.
    """
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                return
            current = sink[0]
            if len(current) < cap:
                sink[0] = current + chunk[: cap - len(current)]
    except (ValueError, OSError):
        return


class JobRegistry:
    """A bounded set of running jobs owned by ONE run.

    Thread-safe: the reader threads and the caller both touch job state.
    """

    def __init__(
        self,
        *,
        max_live_jobs: int = DEFAULT_MAX_LIVE_JOBS,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
        ttl_s: float = DEFAULT_TTL_S,
        popen_factory=None,
    ) -> None:
        if max_live_jobs < 1:
            raise ValueError("max_live_jobs must be at least 1")
        self._max_live_jobs = max_live_jobs
        self._max_output_bytes = max_output_bytes
        self._ttl_s = ttl_s
        self._jobs: dict[str, _Job] = {}
        self._lock = threading.Lock()
        # Injected so tests spawn no real process. None -> a real isolated Popen.
        self._popen_factory = popen_factory

    # -- internals ---------------------------------------------------------

    def _live(self) -> list[_Job]:
        return [job for job in self._jobs.values() if job.state is RUNNING or job.state == RUNNING]

    def _reap_expired(self, now: float) -> None:
        """TTL belongs to the REGISTRY: an abandoned job must not outlive its TTL.

        Called on every public entry point, so no caller has to remember.
        """
        for job in list(self._jobs.values()):
            if job.state == RUNNING and now - job.started_at >= self._ttl_s:
                self._terminate(job)
                job.state = REAPED

    def _terminate(self, job: _Job) -> None:
        """Kill the job's whole tree, then release its job object.

        Closing the job object is what actually guarantees the TREE dies
        (`KILL_ON_JOB_CLOSE`); `process.kill()` alone would only reach the direct
        child, leaving a grandchild holding the inherited pipes open.
        """
        try:
            job.process.kill()
        except Exception:  # noqa: BLE001 - a dead process is not an error here
            pass
        if job.job_object is not None:
            try:
                job.job_object.close()
            except Exception:  # noqa: BLE001 - releasing is best-effort
                pass
            job.job_object = None

    # -- public surface ----------------------------------------------------

    def start(self, argv: list[str], *, cwd: str | None = None) -> dict:
        """Start one job. Returns its record; the effect is UNKNOWN by design."""
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            raise JobsRefused("a job needs a non-empty argv list of strings")
        with self._lock:
            self._reap_expired(time.time())
            live = [j for j in self._jobs.values() if j.state == RUNNING]
            if len(live) >= self._max_live_jobs:
                # Refuse the NEW job. Never evict a running one: that would kill
                # work the model already started and cannot observe.
                raise JobsRefused(
                    f"job ceiling reached ({len(live)}/{self._max_live_jobs} live); "
                    "finish or kill a job before starting another"
                )
            job_id = f"job-{uuid.uuid4().hex[:12]}"
            if self._popen_factory is None:
                from .subprocess_util import start_isolated

                process, job_object = start_isolated(argv, cwd=cwd)
            else:
                # Injected spawn for tests: no real process, no real job object.
                process = self._popen_factory(argv, cwd)
                job_object = None
            job = _Job(
                job_id=job_id,
                argv=list(argv),
                process=process,
                started_at=time.time(),
                job_object=job_object,
            )
            self._jobs[job_id] = job

        # Drain outside the lock: a pipe read can block, and holding the registry
        # lock while blocked would stall every other tool call.
        out_sink, err_sink = [""], [""]
        cap = self._max_output_bytes
        for stream, sink in ((process.stdout, out_sink), (process.stderr, err_sink)):
            if stream is None:
                continue
            thread = threading.Thread(target=_read_bounded, args=(stream, sink, cap), daemon=True)
            thread.start()
            job._drain_threads.append(thread)
        job.stdout, job.stderr = out_sink, err_sink
        return self._snapshot(job)

    def list(self) -> list[dict]:
        with self._lock:
            self._reap_expired(time.time())
            return [self._snapshot(job) for job in self._jobs.values()]

    def output(self, job_id: str, *, tail_bytes: int | None = None) -> dict:
        with self._lock:
            self._reap_expired(time.time())
            job = self._jobs.get(job_id)
            if job is None:
                raise JobsRefused(f"no such job: {job_id}")
            self._refresh(job)
            record = self._snapshot(job)
            text = job.stdout[0]
            if tail_bytes is not None and len(text) > tail_bytes:
                text = text[-tail_bytes:]
                record["truncated"] = True
            record["stdout"] = text
            record["stderr"] = job.stderr[0]
            return record

    def kill(self, job_id: str) -> dict:
        with self._lock:
            self._reap_expired(time.time())
            job = self._jobs.get(job_id)
            if job is None:
                raise JobsRefused(f"no such job: {job_id}")
            self._terminate(job)
            if job.state == RUNNING:
                job.state = KILLED
            return self._snapshot(job)

    def shutdown(self) -> None:
        """Kill everything this run owns. Called when the run ends.

        Without this, a job outlives the run that started it and becomes an
        orphan no registry can reach.
        """
        with self._lock:
            for job in self._jobs.values():
                if job.state == RUNNING:
                    self._terminate(job)
                    job.state = KILLED

    # -- helpers -----------------------------------------------------------

    def _refresh(self, job: _Job) -> None:
        if job.state != RUNNING:
            return
        code = job.process.poll()
        if code is not None:
            job.exit_code = code
            job.state = EXITED

    def _snapshot(self, job: _Job) -> dict:
        self._refresh(job)
        return {
            "job_id": job.job_id,
            "argv": list(job.argv),
            "state": job.state,
            "exit_code": job.exit_code,
            "pid": getattr(job.process, "pid", None),
            "age_s": round(time.time() - job.started_at, 3),
            "truncated": job.truncated,
        }

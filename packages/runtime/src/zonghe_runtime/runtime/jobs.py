"""UPG3 - background jobs: a bounded registry this run OWNS and shuts down.

Core has this (veritas/jobs.py, ADR-0050) and the Native Runtime declared the four job_* tools
without implementing any of them. This module is the Runtime half, mirroring the same design rather
than inventing a second one.

## Why a registry and not four loose adapters

A background job is the one tool family whose effect OUTLIVES the call that started it. That makes
three questions unanswerable unless something owns the set:

  * How many may run at once?       -> a ceiling, and it refuses the NEW job rather than
                                      evicting a running one, because evicting would kill work
                                      the model already started and can no longer observe.
  * What if nobody ever asks again? -> a TTL, reaped on every entry point, so an abandoned job
                                      cannot outlive it.
  * What happens at the end?        -> an explicit shutdown, because otherwise a job outlives
                                      the run that started it and becomes an orphan no registry
                                      can reach.

## Tree ownership, again

job_start inherits the run_code property: the child is created suspended, assigned to an owned
job object, and resumed only then. Terminating closes the job object, which is what actually kills
the TREE (KILL_ON_JOB_CLOSE); process.kill() alone reaches the direct child only and leaves a
grandchild holding the inherited pipes open.

## What this module does NOT claim

Reading a job output is not evidence of anything the job did to the world. The task is a
NON_IDEMPOTENT_COMMAND precisely because starting one is a real effect that cannot be replayed, and
nothing here settles completion -- Core does that.
"""

from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


#: How many jobs one run may hold live. A ceiling is what makes "background" bounded.
DEFAULT_MAX_LIVE_JOBS = 4
#: Per-stream output cap. The same refusal to be unbounded as every other tool here.
DEFAULT_MAX_OUTPUT_BYTES = 64 * 1024
#: An abandoned job must not outlive this.
DEFAULT_TTL_S = 900.0

#: Job states. Deliberately NOT sharing a vocabulary with DelegationStatus or any lifecycle enum:
#: a job is an OS process this run owns, not a task, and giving it task-shaped words would invite
#: reading these as verification states.
RUNNING = "RUNNING"
EXITED = "EXITED"
KILLED = "KILLED"
REAPED = "REAPED"


class JobsRefused(RuntimeError):
    """A job operation that must not happen. Raised before any effect."""


@dataclass
class _Job:
    job_id: str
    argv: "list[str]"
    process: Any
    started_at: float
    job_object: Any = None
    state: str = RUNNING
    exit_code: "int | None" = None
    truncated: bool = False
    stdout: "list[str]" = field(default_factory=lambda: [""])
    stderr: "list[str]" = field(default_factory=lambda: [""])
    drain_threads: "list[threading.Thread]" = field(default_factory=list)


def _read_bounded(stream: Any, sink: "list[str]", cap: int) -> None:
    """Drain a pipe into `sink[0]`, never exceeding `cap`. Stops reading once full.

    A drain thread that RAISES dies silently, and a dead drain thread means the pipe fills and the
    child blocks forever on write -- a hang that looks like a hung job rather than like a reader
    bug. So the except is here, next to the read, and the `truncated` flag is set by the caller that
    can still see it.
    """
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                return
            if isinstance(chunk, bytes):
                chunk = chunk.decode("utf-8", errors="replace")
            current = sink[0]
            if len(current) >= cap:
                sink[0] = current
                return
            sink[0] = current + chunk[: cap - len(current)]
    except (ValueError, OSError):
        return


class JobRegistry:
    """A bounded set of running jobs owned by ONE run. Thread-safe.

    The reader threads and the caller both touch job state, so every public entry point takes the
    lock -- and the DRAIN happens outside it, because a pipe read can block and holding the registry
    lock while blocked would stall every other tool call in the run.

    `popen_factory` is injected so tests spawn no real process; `None` uses the real isolated spawn.
    """

    def __init__(
        self,
        *,
        workspace_root: Path,
        max_live_jobs: int = DEFAULT_MAX_LIVE_JOBS,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
        ttl_s: float = DEFAULT_TTL_S,
        popen_factory: "Any | None" = None,
    ) -> None:
        if max_live_jobs < 1:
            raise ValueError("max_live_jobs must be at least 1")
        self.workspace_root = Path(workspace_root)
        self._max_live_jobs = max_live_jobs
        self._max_output_bytes = max_output_bytes
        self._ttl_s = ttl_s
        self._jobs: "dict[str, _Job]" = {}
        self._lock = threading.Lock()
        self._popen_factory = popen_factory

    # -- internals ------------------------------------------------------------------

    def _reap_expired(self, now: float) -> None:
        """TTL belongs to the REGISTRY: an abandoned job must not outlive its TTL.

        Called on every public entry point, so no caller has to remember.
        """
        for job in list(self._jobs.values()):
            if job.state == RUNNING and now - job.started_at >= self._ttl_s:
                self._terminate(job)
                job.state = REAPED

    def _terminate(self, job: _Job) -> None:
        """Kill the job whole TREE, then release its job object.

        Closing the job object is what actually guarantees the tree dies (KILL_ON_JOB_CLOSE);
        process.kill() alone would only reach the direct child, leaving a grandchild holding the
        inherited pipes open.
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

    def _refresh(self, job: _Job) -> None:
        if job.state != RUNNING:
            return
        code = job.process.poll()
        if code is not None:
            job.exit_code = code
            job.state = EXITED

    def _snapshot(self, job: _Job) -> "dict[str, Any]":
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

    # -- public surface -------------------------------------------------------------

    def start(self, argv: "list[str]", *, cwd: str | None = None) -> "dict[str, Any]":
        """Start one job. Returns its record; the effect is UNKNOWN by design.

        UNKNOWN because the caller cannot know whether the job reached a useful state just because
        it launched -- the record says RUNNING, which is a fact about the process, not a claim about
        the work.
        """
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            raise JobsRefused("a job needs a non-empty argv list of strings")
        with self._lock:
            self._reap_expired(time.time())
            # REFRESH before counting. Reading `state` alone counts a job that has already exited as
            # live, so the ceiling saturates permanently and a run that finished its jobs can never
            # start another. Found by `test_a_finished_job_frees_a_slot`; the fix is the refresh, not
            # a looser ceiling.
            for job in self._jobs.values():
                self._refresh(job)
            live = [j for j in self._jobs.values() if j.state == RUNNING]
            if len(live) >= self._max_live_jobs:
                # Refuse the NEW job. Never evict a running one: that would kill work the model
                # already started and can no longer observe.
                raise JobsRefused(
                    "job ceiling reached (%d/%d live); finish or kill a job before starting another"
                    % (len(live), self._max_live_jobs)
                )
            job_id = "job-%s" % uuid.uuid4().hex[:12]
            if self._popen_factory is None:
                from .tool_adapters import _spawn_owned_process

                process, job_object = _spawn_owned_process(
                    argv, cwd=str(cwd or self.workspace_root)
                )
            else:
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

        # Drain OUTSIDE the lock: a pipe read can block, and holding the registry lock while
        # blocked would stall every other tool call.
        cap = self._max_output_bytes
        for stream, sink in ((process.stdout, job.stdout), (process.stderr, job.stderr)):
            if stream is None:
                continue
            thread = threading.Thread(target=_read_bounded, args=(stream, sink, cap), daemon=True)
            thread.start()
            job.drain_threads.append(thread)
        return self._snapshot(job)

    def list(self) -> "list[dict[str, Any]]":
        with self._lock:
            self._reap_expired(time.time())
            return [self._snapshot(job) for job in self._jobs.values()]

    def output(self, job_id: str, *, tail_bytes: int | None = None) -> "dict[str, Any]":
        with self._lock:
            self._reap_expired(time.time())
            job = self._jobs.get(job_id)
            if job is None:
                raise JobsRefused("no such job: %s" % job_id)
            self._refresh(job)
            record = self._snapshot(job)
            text = job.stdout[0]
            if tail_bytes is not None and len(text) > tail_bytes:
                text = text[-tail_bytes:]
                record["truncated"] = True
            record["stdout"] = text
            record["stderr"] = job.stderr[0]
            return record

    def kill(self, job_id: str) -> "dict[str, Any]":
        with self._lock:
            self._reap_expired(time.time())
            job = self._jobs.get(job_id)
            if job is None:
                raise JobsRefused("no such job: %s" % job_id)
            self._terminate(job)
            if job.state == RUNNING:
                job.state = KILLED
            return self._snapshot(job)

    def shutdown(self) -> None:
        """Kill everything this run owns. Called when the run ends.

        Without this, a job outlives the run that started it and becomes an orphan no registry can
        reach -- which is the failure the whole module exists to prevent.
        """
        with self._lock:
            for job in self._jobs.values():
                if job.state == RUNNING:
                    self._terminate(job)
                    job.state = KILLED

    def __len__(self) -> int:
        return len(self._jobs)
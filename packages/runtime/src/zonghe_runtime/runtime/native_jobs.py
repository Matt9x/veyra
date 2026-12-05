"""Task-owned Native jobs. OS observations are facts, never permission or task verdicts."""
from dataclasses import dataclass,field,asdict
from pathlib import Path
import os,json,hashlib,threading,time,math,base64,queue as queue_module
from .native_commands import NativeCommandConfig,NativeCommandCapture,_command_environment
from .tool_adapters import _OwnedProcessTree
from .native_paths import reject_reparse_segments,NativePathRefused
from .tool_args import args_digest_of
from .raw_artifacts import TypedRawArtifactStorage

class NativeJobRefused(ValueError):pass

def _owned_windows_tree_empty(tree):
    """Read only the original Job Object; a parent exit alone is insufficient."""
    try:
        if os.name!="nt" or tree.ownership_mechanism!="windows_job":return False
        process=tree._process;handle=tree._job
        if process is None or handle is None or process.poll() is None:return False
        import ctypes
        from ctypes import wintypes
        class Accounting(ctypes.Structure):
            _fields_=[("TotalUserTime",ctypes.c_longlong),("TotalKernelTime",ctypes.c_longlong),
                ("ThisPeriodTotalUserTime",ctypes.c_longlong),("ThisPeriodTotalKernelTime",ctypes.c_longlong),
                ("TotalPageFaultCount",wintypes.DWORD),("TotalProcesses",wintypes.DWORD),
                ("ActiveProcesses",wintypes.DWORD),("TotalTerminatedProcesses",wintypes.DWORD)]
        query=ctypes.WinDLL("kernel32",use_last_error=True).QueryInformationJobObject
        query.argtypes=[wintypes.HANDLE,wintypes.DWORD,wintypes.LPVOID,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD)]
        query.restype=wintypes.BOOL
        accounting=Accounting();returned=wintypes.DWORD()
        return bool(query(handle,1,ctypes.byref(accounting),ctypes.sizeof(accounting),ctypes.byref(returned))) and returned.value==ctypes.sizeof(accounting) and accounting.ActiveProcesses==0
    except (OSError,ValueError,TypeError,AttributeError):return False

@dataclass(frozen=True)
class NativeJobConfig:
    executables:tuple[tuple[str,str],...]
    max_lifetime_s:int=30
    max_output_bytes:int=65536
    max_argument_bytes:int=65536
    max_live_jobs:int=3
    max_total_jobs:int=128
    #: G11.2 -- OPT-IN. Default False keeps the frozen ordinary-job behaviour exactly as it was:
    #: stdin is closed at start and the job cannot be written to. A persistent terminal is the
    #: only consumer that turns this on, and it is a Host configuration decision, never a model
    #: argument. `NativeJobRegistry.write_input` is the only writer and it refuses unless this
    #: is True, so "ordinary jobs are one-shot" stays a property of the object, not a promise.
    interactive_stdin:bool=False
    def __post_init__(self):
        NativeCommandConfig(self.executables,self.max_output_bytes,self.max_lifetime_s,self.max_argument_bytes)
        if type(self.max_live_jobs) is not int or not 1<=self.max_live_jobs<=3:raise NativeJobRefused("FINITE_LIVE_JOB_LIMIT")
        if type(self.max_total_jobs) is not int or not 1<=self.max_total_jobs<=128:raise NativeJobRefused("FINITE_JOB_HISTORY_LIMIT")
        if type(self.interactive_stdin) is not bool:raise NativeJobRefused("FINITE_JOB_STDIN_MODE")

@dataclass(frozen=True)
class NativeJobBinding:
    run_id:str
    invocation_id:str
    reservation_id:str
    args_digest:str
    authority_epoch:int
    holder:str
    attempt_id:str=""
    def __post_init__(self):
        if any(type(v) is not str or not v or v!=v.strip() for v in (self.run_id,self.invocation_id,self.reservation_id,self.args_digest,self.holder)) or type(self.authority_epoch) is not int or self.authority_epoch<0:
            raise NativeJobRefused("TRUSTED_CORE_DISPATCH_BINDING_REQUIRED")

@dataclass(frozen=True)
class NativeJobProcessFact:
    event:str
    job_id:str
    binding:NativeJobBinding
    execution_argv:tuple[str,...]
    execution_cwd:str
    process_id:int
    state:str
    exit_code:int|None
    stdout:bytes
    stderr:bytes
    capture_complete:bool
    observed_bytes:int
    wall_seconds:int
    ownership_mechanism:str
    reclaimed:bool
    stop_reason:str

@dataclass
class _Job:
    job_id:str
    binding:NativeJobBinding
    argv:tuple[str,...]
    cwd:str
    tree:object
    started:float
    maximum_lifetime:int
    buffers:list=field(default_factory=lambda:[bytearray(),bytearray()])
    observed:int=0
    eof:list=field(default_factory=lambda:[False,False])
    partial:bool=False
    reader_error:bool=False
    stop_reason:str=""
    exit_code:int|None=None
    state:str="RUNNING"
    threads:list=field(default_factory=list)
    timer:object=None
    terminal_reported:bool=False
    terminal_wall_seconds:int|None=None
    artifact_ids:tuple[str,...]=()
    artifact_missing:bool=False
    core_job_id:str=""
    #: G11.2 -- the ONE stdin writer. It is a registry-owned thread, exactly like the two reader
    #: threads, because `_owner()` forbids another thread from touching the process. The request
    #: queue is bounded, so a stuck child cannot grow memory, and every request carries a
    #: completion slot the caller waits on with a timeout.
    input_queue:object=None
    input_thread:object=None

class NativeJobRegistry:
    def __init__(self,*,root,workspace,run_id,config,reporter=None,path_policy=None):
        if not isinstance(config,NativeJobConfig):raise NativeJobRefused("TRUSTED_JOB_CONFIG_REQUIRED")
        self.root=Path(root);self.workspace=Path(workspace);self.run_id=run_id;self.config=config
        self.reporter=reporter;self.path_policy=path_policy;self.owner=threading.get_ident();self.lock=threading.RLock()
        self.root.mkdir(parents=True,exist_ok=True);reject_reparse_segments(self.root)
        lease_path=self.root/"writer.lock";reject_reparse_segments(lease_path)
        self._lease=lease_path.open("a+b")
        try:
            if lease_path.stat().st_size==0:self._lease.write(b"0");self._lease.flush()
            self._lease.seek(0)
            if os.name=="nt":
                import msvcrt
                msvcrt.locking(self._lease.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(self._lease.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError:
            self._lease.close();raise NativeJobRefused("JOB_WRITER_ALREADY_ACTIVE") from None
        self.path=self.root/"jobs.json";reject_reparse_segments(self.path);self.jobs={};self.past={};self.report_errors=[];self.closed=False
        self.raw=TypedRawArtifactStorage(root=self.root/"raw",max_artifact_bytes=config.max_output_bytes)
        if self.path.exists():
            try:
                if self.path.stat().st_size>1<<20:raise ValueError()
                def unique(pairs):
                    result={}
                    for key,value in pairs:
                        if key in result:raise ValueError()
                        result[key]=value
                    return result
                raw=json.loads(self.path.read_text(encoding="utf-8"),object_pairs_hook=unique)
                body=raw["body"]
                if raw["sha256"]!=hashlib.sha256(self._encode(body)).hexdigest() or set(body)!={"version","run_id","records"} or body["version"]!=1 or body["run_id"]!=run_id or type(body["records"]) is not list or len(body["records"])>config.max_total_jobs:raise ValueError()
                for record in body["records"]:
                    if type(record) is not dict or not {"job_id","invocation_id","args_digest","state"}<=set(record) or record["job_id"] in self.past:raise ValueError()
                    if any(type(record[key]) is not str or not record[key] or record[key]!=record[key].strip() for key in ("job_id","invocation_id","args_digest")):raise ValueError()
                    if record["state"] not in ("DISPATCHING","RUNNING","EXITED","KILLED","UNKNOWN"):raise ValueError()
                    self.past[record["job_id"]]={**record,"state":"UNKNOWN","owned":False,"exit_code":None,"capture_complete":False}
            except (ValueError,KeyError,TypeError,OSError):
                self._lease.close();raise NativeJobRefused("JOB_STATE_CORRUPT") from None
    def _owner(self):
        if threading.get_ident()!=self.owner:raise NativeJobRefused("JOB_OWNER_THREAD_REQUIRED")
    @staticmethod
    def _encode(value):return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
    def _persist(self):
        records=list(self.past.values())+[self._record(job) for job in self.jobs.values()]
        body=dict(version=1,run_id=self.run_id,records=records)
        payload=self._encode(dict(body=body,sha256=hashlib.sha256(self._encode(body)).hexdigest()))
        if len(payload)>1<<20:raise NativeJobRefused("JOB_STATE_LIMIT")
        target=self.path.with_suffix(".tmp")
        reject_reparse_segments(self.path);reject_reparse_segments(target)
        with target.open("wb") as output:output.write(payload);output.flush();os.fsync(output.fileno())
        target.replace(self.path)
        if os.name!="nt":
            directory=os.open(self.root,os.O_RDONLY)
            try:os.fsync(directory)
            finally:os.close(directory)
    def _record(self,job):
        return dict(job_id=job.job_id,invocation_id=job.binding.invocation_id,args_digest=job.binding.args_digest,
            state=job.state,owned=True,exit_code=job.exit_code,capture_complete=all(job.eof) and not job.partial and not job.reader_error and not job.stop_reason,
            observed_bytes=job.observed,stop_reason=job.stop_reason,core_job_id=job.core_job_id,artifact_ids=list(job.artifact_ids),artifact_missing=job.artifact_missing)
    def validate_arguments(self,arguments):
        """D1 -- validate a Host-originated job's arguments WITHOUT starting it.

        `open` runs the same argv/cwd/executable checks BEFORE the Core approval round trip,
        because the approval is consumed by the resume: a local refusal afterwards would
        leave an approved invocation that can never start.
        """
        self._owner();self._args(arguments);return True

    def _args(self,arguments):
        if type(arguments) is not dict or set(arguments)-{"argv","cwd","timeout_s"}:raise NativeJobRefused("JOB_ARGUMENTS_INVALID")
        argv=arguments.get("argv")
        if type(argv) is not list or not argv or len(argv)>256 or any(type(v) is not str or not v or "\x00" in v for v in argv):raise NativeJobRefused("JOB_ARGV_INVALID")
        if sum(len(v.encode()) for v in argv)>self.config.max_argument_bytes:raise NativeJobRefused("JOB_ARGUMENT_LIMIT")
        executable=dict(self.config.executables).get(argv[0])
        if executable is None:executable=next((value for _,value in self.config.executables if os.path.normcase(value)==os.path.normcase(argv[0])),None)
        if executable is None:raise NativeJobRefused("HOST_JOB_EXECUTABLE_NOT_CONFIGURED")
        cwd=arguments.get("cwd",".")
        if type(cwd) is not str:raise NativeJobRefused("JOB_CWD_INVALID")
        selected=Path(os.path.abspath(self.workspace/cwd))
        if selected!=self.workspace and self.workspace not in selected.parents:raise NativeJobRefused("JOB_CWD_OUTSIDE_WORKSPACE")
        reject_reparse_segments(selected)
        if not selected.is_dir():raise NativeJobRefused("JOB_CWD_INVALID")
        if self.path_policy is not None:self.path_policy().check(str(selected),navigate=True)
        deadline=arguments.get("timeout_s",self.config.max_lifetime_s)
        if type(deadline) is not int or not 1<=deadline<=self.config.max_lifetime_s:raise NativeJobRefused("JOB_LIFETIME_INVALID")
        return tuple([executable,*argv[1:]]),str(selected),deadline
    def _report(self,job,event):
        fact=NativeJobProcessFact(event,job.job_id,job.binding,job.argv,job.cwd,job.tree._process.pid if job.tree._process is not None else 0,
            job.state,job.exit_code,bytes(job.buffers[0]),bytes(job.buffers[1]),all(job.eof) and not job.partial and not job.reader_error and not job.stop_reason,
            job.observed,job.terminal_wall_seconds if job.terminal_wall_seconds is not None else math.ceil(time.monotonic()-job.started),job.tree.ownership_mechanism,job.tree.reclaimed_known,job.stop_reason)
        if self.reporter is not None:
            try:self.reporter(fact)
            except Exception as exc:
                self.report_errors.append(type(exc).__name__);self.report_errors[:]=self.report_errors[-32:]
                if event!="TERMINAL":self._signal(job,"CORE_REPORT_UNKNOWN")
                job.state="UNKNOWN"
        return fact
    def _signal(self,job,reason):
        with self.lock:
            if not job.stop_reason:job.stop_reason=reason
        job.tree.reclaim_owned()
    def _deadline(self,job):
        # Timer observations never report Core facts or persist an outcome. The
        # owner still collects EOF and reclaims this same tree before terminal.
        with self.lock:
            if job.terminal_reported:return
            if not job.stop_reason and _owned_windows_tree_empty(job.tree):return
            self._signal(job,"DEADLINE")
    def signal_cancel_all(self):
        # Input thread may signal owned handles; no Core or durable writes here.
        for job in list(self.jobs.values()):
            if not job.tree.reclaimed_known:self._signal(job,"CANCELLED")
    def start(self,binding,arguments):
        self._owner()
        if self.closed:raise NativeJobRefused("JOB_REGISTRY_CLOSED")
        if not isinstance(binding,NativeJobBinding) or binding.run_id!=self.run_id or args_digest_of(arguments)!=binding.args_digest:raise NativeJobRefused("JOB_BINDING_MISMATCH")
        job_id="job-"+hashlib.sha256((self.run_id+":"+binding.invocation_id).encode()).hexdigest()[:24]
        if job_id in self.past:return dict(self.past[job_id])
        if job_id in self.jobs:self._refresh(self.jobs[job_id]);return self._record(self.jobs[job_id])
        if len(self.past)+len(self.jobs)>=self.config.max_total_jobs:raise NativeJobRefused("JOB_HISTORY_LIMIT")
        for job in self.jobs.values():self._refresh(job)
        # UNKNOWN is not evidence of reclamation. Every still-owned unreclaimed
        # tree consumes a slot, regardless of its presentation/Core-report state.
        if sum(not job.tree.reclaimed_known for job in self.jobs.values())>=self.config.max_live_jobs:raise NativeJobRefused("LIVE_JOB_LIMIT")
        argv,cwd,deadline=self._args(arguments)
        # Immutable intent precedes OS creation and cannot be acknowledged as an empty state on restart.
        self.past[job_id]=dict(job_id=job_id,invocation_id=binding.invocation_id,args_digest=binding.args_digest,state="DISPATCHING",owned=False,exit_code=None,capture_complete=False)
        self._persist()
        tree=_OwnedProcessTree();job=_Job(job_id,binding,argv,cwd,tree,time.monotonic(),deadline)
        try:tree._start(list(argv),cwd=cwd,env=_command_environment(self.config.executables),require_owned=True)
        except BaseException:
            tree.reclaim_owned();self.past[job_id]["state"]="UNKNOWN";self._persist();raise
        self.past.pop(job_id);self.jobs[job_id]=job
        # G11.2 -- opt-in only. `interactive_stdin=False` (the default) closes stdin here, exactly
        # as before, so an ordinary job still cannot be written to. When it is True the pipe stays
        # open and `write_input` is the one writer; nothing else in the registry touches stdin.
        if not self.config.interactive_stdin:tree._process.stdin.close()
        def reader(number,stream):
            try:
                while True:
                    chunk=stream.read1(16384)
                    if not chunk:
                        job.eof[number]=True;break
                    with self.lock:
                        job.observed+=len(chunk);room=self.config.max_output_bytes-sum(len(v) for v in job.buffers)
                        job.buffers[number].extend(chunk[:max(0,room)])
                        if len(chunk)>room:job.partial=True
                    if job.partial:self._signal(job,"OUTPUT_LIMIT");break
            except (OSError,ValueError):job.reader_error=True
            finally:stream.close()
        for number,stream in enumerate((tree._process.stdout,tree._process.stderr)):
            thread=threading.Thread(target=reader,args=(number,stream),daemon=True);job.threads.append(thread);thread.start()
        if self.config.interactive_stdin:self._start_input_writer(job)
        job.timer=threading.Timer(deadline,lambda:self._deadline(job));job.timer.daemon=True;job.timer.start()
        self._persist();self._report(job,"STARTED");self._refresh(job)
        return self._record(job)
    def _start_input_writer(self,job):
        """G11.2 -- the writer thread. Same ownership shape as the two reader threads.

        A pipe write blocks once the OS buffer fills and the child never drains it. Doing that on
        the owner thread would hang the whole run, and doing it on a throwaway thread violates
        `_owner()`. So the writer lives here, in the registry, and callers hand it a request and
        wait a bounded time for its completion slot.
        """
        # Bounded on purpose: a child that never drains its stdin must not grow memory, and the
        # queue depth is the job's own call budget rather than a new configuration knob.
        queue=queue_module.Queue(maxsize=8)
        def writer():
            while True:
                item=queue.get()
                if item is None:return
                data,slot=item
                try:
                    stream=job.tree._process.stdin if job.tree._process is not None else None
                    if stream is None or stream.closed or job.terminal_reported:raise NativeJobRefused("JOB_STDIN_CLOSED")
                    stream.write(data);stream.flush();slot["ok"]=True
                except NativeJobRefused as exc:slot["code"]=str(exc)
                except (OSError,ValueError):slot["code"]="JOB_STDIN_CLOSED"
        thread=threading.Thread(target=writer,daemon=True)
        job.input_queue=queue;job.input_thread=thread;thread.start()
    def _submit_input(self,job,data,timeout_s):
        """Hand one bounded write to the writer thread and wait at most `timeout_s`."""
        if job.input_queue is None:raise NativeJobRefused("JOB_STDIN_NOT_ENABLED")
        slot={}
        try:job.input_queue.put_nowait((data,slot))
        except queue_module.Full:raise NativeJobRefused("JOB_STDIN_BACKLOG") from None
        deadline=time.monotonic()+timeout_s
        while time.monotonic()<deadline:
            if slot.get("ok") or slot.get("code"):break
            time.sleep(0.01)
        if slot.get("ok"):return len(data)
        if slot.get("code"):raise NativeJobRefused(slot["code"])
        raise NativeJobRefused("JOB_STDIN_OUTCOME_UNKNOWN")
    def _refresh(self,job):
        if job.terminal_reported:return
        code=job.tree._process.poll()
        if code is None:
            self._report(job,"ALIVE");return
        job.exit_code=code
        if job.timer is not None:job.timer.cancel()
        # G11.2 -- an opted-in job's stdin is still open here; close it so the pipe handle does
        # not outlive the process. Best-effort and idempotent: the tree reclamation below is what
        # actually guarantees no orphan, this only releases our end.
        stream=job.tree._process.stdin if job.tree._process is not None else None
        if stream is not None and not stream.closed:
            try:stream.close()
            except OSError:pass
        job.terminal_wall_seconds=math.ceil(time.monotonic()-job.started)
        reclaimed=job.tree.reclaim_owned()
        for thread in job.threads:thread.join(1)
        if any(thread.is_alive() for thread in job.threads):job.reader_error=True
        job.state="UNKNOWN" if job.stop_reason=="CORE_REPORT_UNKNOWN" else "EXITED" if not job.stop_reason and reclaimed else "KILLED" if reclaimed else "UNKNOWN"
        if not reclaimed:job.stop_reason="RECLAIM_UNKNOWN"
        ids=[]
        for number,stream in enumerate(("stdout","stderr")):
            try:pointer=self.raw.save(artifact_id=job.job_id+":"+stream,stream=stream,data=bytes(job.buffers[number]),
                capture_complete=job.eof[number] and not job.partial and not job.reader_error and not job.stop_reason)
            except Exception:pointer=None
            if pointer is not None:ids.append(pointer.artifact_id)
            else:job.artifact_missing=True
        job.artifact_ids=tuple(ids)
        if job.artifact_missing:
            job.state='UNKNOWN'
            if not job.stop_reason:job.stop_reason='ARTIFACT_SAVE_FAILED'
        self._persist();self._report(job,"TERMINAL");self._persist();job.terminal_reported=True
    def bind_core_job(self,runtime_job_id,core_job_id):
        """Owner host receipt projection; this mapping cannot grant dispatch permission."""
        self._owner();job=self._owned(runtime_job_id)
        if type(core_job_id) is not str or not core_job_id or core_job_id!=core_job_id.strip():raise NativeJobRefused("CORE_JOB_ID_REQUIRED")
        if job.core_job_id and job.core_job_id!=core_job_id:raise NativeJobRefused("CORE_JOB_BINDING_CHANGED")
        if any(other is not job and other.core_job_id==core_job_id for other in self.jobs.values()):raise NativeJobRefused("CORE_JOB_BINDING_CHANGED")
        job.core_job_id=core_job_id;self._persist()
    def runtime_job_for(self,core_job_id):
        self._owner()
        for job in self.jobs.values():
            if job.core_job_id and job.core_job_id==core_job_id:return job.job_id
        raise NativeJobRefused("OWNED_HANDLE_REQUIRED")
    def catalogue(self):
        self._owner()
        for job in self.jobs.values():self._refresh(job)
        return [dict(value) for value in self.past.values()]+[self._record(job) for job in self.jobs.values()]
    def _owned(self,job_id):
        if type(job_id) is not str or job_id not in self.jobs:raise NativeJobRefused("OWNED_HANDLE_REQUIRED")
        return self.jobs[job_id]
    def output(self,job_id,*,offset=0,max_bytes=1024):
        self._owner();job=self._owned(job_id);self._refresh(job)
        if type(offset) is not int or offset<0 or type(max_bytes) is not int or not 1<=max_bytes<=min(8192,self.config.max_output_bytes):raise NativeJobRefused("FINITE_JOB_OUTPUT_PAGE")
        value=self._record(job)
        for number,name in enumerate(("stdout","stderr")):
            data=bytes(job.buffers[number]);page=data[offset:offset+max_bytes]
            value[name+"_base64"]=base64.b64encode(page).decode();value[name+"_captured_bytes"]=len(data);value[name+"_more"]=offset+len(page)<len(data)
        value["offset"]=offset;return value
    def write_input(self,job_id,data,*,timeout_s=5.0):
        """G11.2 -- the ONE stdin writer entry point. Refused unless the job opted in.

        Deliberately narrow: owner thread only, bytes only, non-empty, and the pipe must still be
        open. The caller owns the size/rate budget (the terminal registry does), because a budget
        split between two layers is a budget that can disagree with itself. The actual write
        happens on the registry's writer thread; this call waits at most `timeout_s`.
        """
        self._owner()
        if not self.config.interactive_stdin:raise NativeJobRefused("JOB_STDIN_NOT_ENABLED")
        job=self._owned(job_id)
        if type(data) is not bytes or not data:raise NativeJobRefused("JOB_STDIN_DATA_INVALID")
        if type(timeout_s) not in (int,float) or not 0.1<=float(timeout_s)<=60.0:raise NativeJobRefused("JOB_STDIN_TIMEOUT_INVALID")
        return self._submit_input(job,data,float(timeout_s))
    def close_input(self,job_id):
        """G11.2 -- signal EOF to an opted-in job. Idempotent; never reclaims the tree."""
        self._owner()
        job=self._owned(job_id)
        stream=job.tree._process.stdin if job.tree._process is not None else None
        if stream is not None and not stream.closed:
            try:stream.close()
            except OSError:pass
    def kill(self,job_id):
        self._owner();job=self._owned(job_id)
        if not job.tree.reclaimed_known:self._signal(job,"CANCELLED")
        self._refresh(job);return self._record(job)
    def capture(self,job_id):
        self._owner();job=self._owned(job_id);self._refresh(job)
        if not job.terminal_reported:return None
        return NativeCommandCapture(job.binding.attempt_id or job.binding.invocation_id,bytes(job.buffers[0]),bytes(job.buffers[1]),job.eof[0],job.eof[1],job.exit_code,
            "OUTCOME_UNKNOWN" if job.stop_reason else "SUCCEEDED" if job.exit_code==0 else "FAILED",job.observed,job.terminal_wall_seconds,
            job.tree._process.pid,job.tree.receipt(),job.stop_reason,job.argv,job.cwd,job.tree.ownership_mechanism,job.tree.reclaimed_known)
    def shutdown(self):
        self._owner();self.signal_cancel_all()
        for job in self.jobs.values():self._refresh(job)
        self.closed=True
        try:self._persist()
        finally:self._lease.close()

class NativeJobAdapter:
    """Broker adapter seam. Lifecycle settlement is a separate typed Core operation.

    binding_for/core_job_for are host owner callbacks, never model arguments.
    This adapter intentionally cannot declare Core effect or budget completion.
    """
    def __init__(self,*,registry,binding_for,core_job_for,lifecycle=None):
        if not isinstance(registry,NativeJobRegistry) or not callable(binding_for) or not callable(core_job_for):
            raise NativeJobRefused('TRUSTED_JOB_LIFECYCLE_BRIDGE_REQUIRED')
        self.registry=registry;self.binding_for=binding_for;self.core_job_for=core_job_for
        self.last_capture=None;self.last_runtime_job_id='';self.last_core_job_id=''
        self.lifecycle=lifecycle;self.dispatch_bindings={};self.control_bindings={};self.lifecycle_invocations=set()
    def prepare_dispatch(self,*,attempt,invocation_id,authority_epoch,core,log=None):
        if self.lifecycle is None or attempt.proposal.tool_id not in ('job_start','job_kill'):return
        bound=core.tool_budget_binding(invocation_id)
        if attempt.proposal.tool_id=='job_kill':
            self.control_bindings[attempt.attempt_id]=(invocation_id,bound['reservation_id'],attempt.proposal.args_digest,
                attempt.identity.body_digest(),bound['actual_args'])
            return
        binding=NativeJobBinding(core._run_id,invocation_id,bound['reservation_id'],attempt.proposal.args_digest,
            authority_epoch,core.holder,attempt.attempt_id)
        self.dispatch_bindings[attempt.attempt_id]=binding
        self.lifecycle.bind_job(binding,bound['actual_args'],attempt.identity.body_digest())
        if log is not None:self.lifecycle.bind_attempt(invocation_id,attempt,log,authority_epoch)
    def lifecycle_pending(self,invocation_id):
        if invocation_id not in self.lifecycle_invocations or invocation_id in self.lifecycle.settlements:return False
        return any(job.binding.invocation_id==invocation_id and job.core_job_id and not job.terminal_reported for job in self.registry.jobs.values())
    def lifecycle_settlement(self,invocation_id):
        if invocation_id not in self.lifecycle_invocations:return None
        from .native_lifecycle import LifecycleSettlement
        return self.lifecycle.settlements.get(invocation_id,LifecycleSettlement(False,None,
            'JOB_RUNNING_RESERVATION_HELD' if self.lifecycle_pending(invocation_id) else 'JOB_LIFECYCLE_UNKNOWN'))
    def cancel(self):self.registry.signal_cancel_all()
    def _public(self,value):
        value=dict(value);runtime_id=value.pop('job_id',None)
        core_id=value.pop('core_job_id','')
        if core_id:value['job_id']=core_id
        value.pop('invocation_id',None);value.pop('args_digest',None)
        if runtime_id and not core_id:value['identity_state']='CORE_JOB_ID_UNAVAILABLE'
        return value
    def invoke(self,invocation):
        from .tools import ToolOutcome
        self.last_capture=None;self.last_runtime_job_id='';self.last_core_job_id=''
        started=time.monotonic();control_closure=None
        failed=False
        try:
            self.registry._owner();args=invocation.args
            if type(args) is not dict:raise NativeJobRefused('JOB_ARGUMENTS_INVALID')
            if invocation.tool_id=='job_start':
                binding=self.dispatch_bindings.get(invocation.attempt_id) if self.lifecycle is not None else self.binding_for(invocation)
                if binding is None:raise NativeJobRefused('TRUSTED_CORE_DISPATCH_BINDING_REQUIRED')
                if self.lifecycle is not None:self.lifecycle_invocations.add(binding.invocation_id)
                record=self.registry.start(binding,args);runtime_id=record['job_id']
                core_id=self.core_job_for(runtime_id)
                self.registry.bind_core_job(runtime_id,core_id)
                record=self.registry._record(self.registry._owned(runtime_id))
                self.last_runtime_job_id=runtime_id;self.last_core_job_id=core_id
                result=self._public(record)
            elif invocation.tool_id=='job_list':
                if args:raise NativeJobRefused('JOB_ARGUMENTS_INVALID')
                result={'jobs':[self._public(record) for record in self.registry.catalogue()]}
            elif invocation.tool_id in ('job_output','job_kill'):
                permitted={'job_id','offset','max_bytes'} if invocation.tool_id=='job_output' else {'job_id'}
                if set(args)-permitted or 'job_id' not in args:raise NativeJobRefused('JOB_ARGUMENTS_INVALID')
                runtime_id=self.registry.runtime_job_for(args['job_id'])
                if invocation.tool_id=='job_kill' and self.lifecycle is not None:
                    control=self.control_bindings.get(invocation.attempt_id)
                    if control is None:raise NativeJobRefused('TRUSTED_CORE_DISPATCH_BINDING_REQUIRED')
                    self.lifecycle_invocations.add(control[0])
                self.last_runtime_job_id=runtime_id;self.last_core_job_id=args['job_id']
                record=self.registry.output(runtime_id,offset=args.get('offset',0),max_bytes=args.get('max_bytes',1024)) if invocation.tool_id=='job_output' else self.registry.kill(runtime_id)
                result=self._public(record)
            else:raise NativeJobRefused('NATIVE_JOB_TOOL_UNAVAILABLE')
            if self.last_runtime_job_id:self.last_capture=self.registry.capture(self.last_runtime_job_id)
            text=json.dumps(result,sort_keys=True,separators=(',',':'))
            if len(text.encode())>self.registry.config.max_output_bytes:raise NativeJobRefused('JOB_PRESENTATION_OUTPUT_LIMIT')
            if invocation.tool_id=='job_kill' and self.lifecycle is not None and self.last_capture is not None:
                from .native_lifecycle import process_ref
                original=self.registry._owned(self.last_runtime_job_id)
                inv,res,digest,binding,args=control
                receipt=self.lifecycle.core.host_job_control_result(idempotency_key='job-control:'+hashlib.sha256(inv.encode()).hexdigest(),
                    invocation_id=inv,reservation_id=res,args_digest=digest,binding_digest=binding,actual_args=args,
                    job_id=self.last_core_job_id,attempt_id=original.binding.attempt_id,process_ref=process_ref(self.last_capture))
                control_closure=self.lifecycle.complete(inv,receipt,observed_bytes=len(text.encode()),wall_seconds=math.ceil(time.monotonic()-started))
        except (NativeJobRefused,NativePathRefused,ValueError,OSError):
            failed=True;text='NATIVE_JOB_REFUSED:OWNED_HANDLE_REQUIRED' if invocation.tool_id in ('job_output','job_kill') else 'NATIVE_JOB_REFUSED:LIFECYCLE_UNAVAILABLE'
            if invocation.tool_id=='job_start' and self.last_runtime_job_id:
                self.registry._signal(self.registry._owned(self.last_runtime_job_id),'CORE_REPORT_UNKNOWN')
        raw=text.encode()
        control_complete=self.lifecycle is not None and (invocation.tool_id in ('job_list','job_output') or control_closure is not None and control_closure.known)
        # The bounded control query is complete even when the original job's process is partial.
        return ToolOutcome(invocation.attempt_id,text,hashlib.sha256(raw).hexdigest(),failed=failed,
            outcome_unknown=not control_complete,capture_complete=control_complete,output_bytes=len(raw),output_digest=hashlib.sha256(raw).hexdigest())

"""Owner-thread SDK callbacks: the existing Broker/Core lifecycle, never a local grant."""
from dataclasses import dataclass,asdict
import json,time,threading
from .real_core_client_v05 import ResourceBounds
from .delegation import DelegationScope
from .effect_class import EffectClass
from .action import ActionProposal
from .tool_args import ToolCallArgs,args_digest_of
from .tool_contracts import ToolEffectClass
from .log import Actor,RuntimeEventKind

@dataclass(frozen=True)
class SDKCallbackConfig:
    bounds:ResourceBounds
    allowed_tool_ids:tuple[str,...]=("read_file",)
    max_callbacks:int=8
    max_argument_bytes:int=4096
    max_output_bytes:int=8192
    def __post_init__(self):
        if not isinstance(self.bounds,ResourceBounds) or self.bounds.tool_calls<1:raise ValueError("trusted SDK bounds required")
        for value,maximum in ((self.max_callbacks,32),(self.max_argument_bytes,65536),(self.max_output_bytes,65536)):
            if type(value) is not int or not 1<=value<=maximum:raise ValueError("finite SDK limits required")
        if not self.allowed_tool_ids or any(type(x) is not str or not x for x in self.allowed_tool_ids):raise ValueError("explicit SDK read tools required")

@dataclass(frozen=True)
class SDKResult:
    status:str
    material:str=""
    artifact_id:str=""
    reason:str=""
    def document(self):return asdict(self)

class SDKCallbackChannel:
    def __init__(self,*,session,invocation_id,config):
        self.session=session;self.invocation_id=invocation_id;self.config=config
        self.owner=threading.get_ident();self.used=0;self.closed=False
    def _record(self,result,tool):
        self.session.log.append(actor=Actor.RUNTIME,kind=RuntimeEventKind.OBSERVATION_RECORDED,
            authority_epoch=self.session._epoch,wall_time=time.time(),detail=json.dumps(dict(event="SDK_CALLBACK",tool=tool,
                source_invocation=self.invocation_id,status=result.status,reason=result.reason,artifact_id=result.artifact_id),sort_keys=True))
        return result
    def call(self,tool_id,arguments):
        if threading.get_ident()!=self.owner:raise RuntimeError("SDK callback must run on Core owner thread")
        def refuse(reason,seal=False):
            if seal:self.closed=True
            return self._record(SDKResult("REFUSED",reason=reason),tool_id)
        if self.closed:return refuse("CHANNEL_STOPPED")
        if self.used>=self.config.max_callbacks:return refuse("CALLBACK_LIMIT",True)
        self.used+=1
        if type(tool_id) is not str or type(arguments) is not dict:return refuse("INVALID_ARGUMENTS")
        manifest=self.session.model_manifest()
        descriptor=manifest.get(tool_id)
        if descriptor is None or not descriptor.callable_now:return refuse("UNAVAILABLE_TOOL")
        if tool_id not in self.config.allowed_tool_ids or descriptor.effect_class is not ToolEffectClass.PURE_READ or "delegate" in descriptor.capabilities:
            return refuse("SDK_READ_SCOPE")
        raw=json.dumps(arguments,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf-8")
        if len(raw)>self.config.max_argument_bytes:return refuse("ARGUMENT_LIMIT")
        if not manifest.validate(tool_id,arguments).ok:return refuse("SCHEMA_REFUSED")
        self.session._drain_session_boundary()
        if self.session.execution_control in ("cancel","pause"):return refuse("USER_CONTROL",True)
        if not self.session._heartbeat_writer():return refuse("OWNER_LOST",True)
        invocation=f"{self.invocation_id}:sdk:{self.used}"
        call=ToolCallArgs(args=dict(arguments))
        dispatch=self.session.broker.dispatch(proposal=ActionProposal(tool_id=tool_id,args_digest=args_digest_of(arguments),call=call),
            attempt_id=invocation+":attempt",invocation_id=invocation,authority_epoch=self.session._epoch,
            log=self.session.log,wall_time=time.time(),delegation_scope=DelegationScope(self.config.allowed_tool_ids),
            delegation_resource=str(arguments.get("path","")),budget_action_class="sdk_callback",budget_bounds=self.config.bounds)
        if dispatch.refused_before_start:return refuse("CORE_OR_DISPATCH_REFUSED:"+dispatch.refusal_reason,True)
        loop=self.session._last_loop
        loop._settle_to_core(dispatch,invocation_id=invocation,epoch=self.session._epoch,log=self.session.log,wall_time=time.time())
        loop._capture_output(dispatch,invocation_id=invocation)
        artifact="artifact:"+invocation if self.session.artifacts.get("artifact:"+invocation) is not None else ""
        material=dispatch.observation.payload if dispatch.observation is not None else ""
        encoded=material.encode("utf-8")
        bounded=encoded[:self.config.max_output_bytes].decode("utf-8",errors="ignore")
        if not dispatch.known or not loop._last_core_settlement_known:
            self.closed=True;return self._record(SDKResult("UNKNOWN",bounded,artifact,"CORE_SETTLEMENT_UNKNOWN"),tool_id)
        return self._record(SDKResult("RETURNED",bounded,artifact),tool_id)


class SDKRunCodeAdapter:
    """Owned code process; its RPC requests are consumed only on the Runtime owner thread.

    Process lifetime is contained. This is not a filesystem/network sandbox.
    """
    def __init__(self,*,workspace_root,callback_factory,timeout_s=20,max_output_bytes=8192,max_code_bytes=65536):
        from pathlib import Path
        if type(timeout_s) is not int or not 1<=timeout_s<=120:raise ValueError("finite SDK deadline required")
        if type(max_output_bytes) is not int or not 1<=max_output_bytes<=65536:raise ValueError("finite SDK output required")
        self.workspace_root=Path(workspace_root);self.callback_factory=callback_factory;self.timeout_s=timeout_s
        self.max_output_bytes=max_output_bytes;self.max_code_bytes=max_code_bytes;self.invocations=[]
        self.last_stdout_bytes=b"";self.last_stderr_bytes=b"";self.last_guest_stdout="";self.last_guest_stderr=""
        self.last_stdout_wire_complete=False;self.last_stderr_wire_complete=False
        self.last_stdout_wire_truncated=False;self.last_stderr_wire_truncated=False
        self.last_exit_code=None;self.tree=None
        self.cancelled=threading.Event()
    def cancel(self):
        self.cancelled.set()
        if self.tree is not None:self.tree.reclaim()
    def invoke(self,invocation):
        from pathlib import Path
        import sys,queue,os
        from .tool_adapters import _OwnedProcessTree
        from .tools import ToolOutcome
        import hashlib
        self.invocations.append(invocation);self.last_exit_code=None;self.last_stdout_bytes=b"";self.last_stderr_bytes=b""
        self.last_guest_stdout="";self.last_guest_stderr="";self.last_stdout_wire_complete=False;self.last_stderr_wire_complete=False
        self.last_stdout_wire_truncated=False;self.last_stderr_wire_truncated=False
        code=invocation.args.get("code")
        def outcome(text,*,failed=False,unknown=False,complete=False):
            return ToolOutcome(attempt_id=invocation.attempt_id,payload=text,payload_digest=hashlib.sha256(text.encode()).hexdigest(),
                failed=failed,outcome_unknown=unknown,effect_receipt="sdk_code:"+invocation.attempt_id,
                capture_complete=complete,output_bytes=len(self.last_stdout_bytes),output_digest=hashlib.sha256(self.last_stdout_bytes).hexdigest())
        if type(code) is not str or not code or len(code.encode("utf-8"))>self.max_code_bytes:return outcome("SDK_CODE_INPUT_LIMIT",failed=True)
        timeout=invocation.args.get("timeout_s",self.timeout_s)
        if type(timeout) is not int or not 1<=timeout<=self.timeout_s:return outcome("SDK_DEADLINE_REFUSED",failed=True)
        if self.cancelled.is_set():return outcome("USER_CANCEL",unknown=True)
        channel=self.callback_factory(invocation)
        frames=queue.Queue(maxsize=8);self.tree=_OwnedProcessTree();tree=self.tree
        reader=None;stderr_reader=None
        # Only OS bootstrapping values are read; provider/host variables are never enumerated or copied.
        env={key:os.environ[key] for key in ("SystemRoot","WINDIR") if key in os.environ}
        env.update(TEMP=str(self.workspace_root),TMP=str(self.workspace_root))
        try:
            tree._start([sys.executable,"-I","-u",str(Path(__file__).with_name("sdk_runner.py"))],cwd=str(self.workspace_root),env=env)
            process=tree._process
            def read_frames():
                while True:
                    line=process.stdout.readline(262145)
                    room=(1<<20)-len(self.last_stdout_bytes)
                    self.last_stdout_bytes+=line[:max(0,room)]
                    if len(line)>max(0,room):self.last_stdout_wire_truncated=True
                    try:frames.put(line,timeout=.2)
                    except queue.Full:return
                    if not line:
                        self.last_stdout_wire_complete=not self.last_stdout_wire_truncated
                        return
                    if len(line)>262144:return
            def drain_stderr():
                while True:
                    raw=process.stderr.read(4096)
                    if not raw:
                        self.last_stderr_wire_complete=not self.last_stderr_wire_truncated
                        return
                    room=(1<<20)-len(self.last_stderr_bytes)
                    self.last_stderr_bytes+=raw[:max(0,room)]
                    if len(raw)>max(0,room):self.last_stderr_wire_truncated=True
            reader=threading.Thread(target=read_frames,daemon=True);stderr_reader=threading.Thread(target=drain_stderr,daemon=True)
            reader.start();stderr_reader.start()
            process.stdin.write(json.dumps(dict(code=code,max_output_bytes=self.max_output_bytes),ensure_ascii=True).encode()+b"\n");process.stdin.flush()
            deadline=time.monotonic()+timeout;seen=set()
            while time.monotonic()<deadline:
                if self.cancelled.is_set():return outcome("USER_CANCEL",unknown=True)
                try:line=frames.get(timeout=.05)
                except queue.Empty:continue
                if not line or len(line)>262144:return outcome("SDK_PROCESS_CAPTURE_UNKNOWN",unknown=True)
                try:frame=json.loads(line.decode("utf-8",errors="strict"))
                except (ValueError,UnicodeError):return outcome("SDK_FRAME_MALFORMED",unknown=True)
                if not isinstance(frame,dict):return outcome("SDK_FRAME_MALFORMED",unknown=True)
                if frame.get("type")=="callback":
                    if set(frame)!={"type","call_id","tool","arguments"} or frame["call_id"]!="sdk-"+str(len(seen)+1):return outcome("SDK_CALLBACK_IDENTITY_REFUSED",unknown=True)
                    seen.add(frame["call_id"])
                    result=channel.call(frame["tool"],frame["arguments"])
                    reply=json.dumps(dict(call_id=frame["call_id"],result=result.document()),ensure_ascii=True).encode()
                    if len(reply)>131072:return outcome("SDK_REPLY_LIMIT",unknown=True)
                    process.stdin.write(reply+b"\n");process.stdin.flush()
                    if result.status!="RETURNED":return outcome("SDK_CALLBACK_"+result.status+":"+result.reason,unknown=True)
                elif frame.get("type")=="result":
                    if type(frame.get("exit_code")) is not int or type(frame.get("partial")) is not bool or type(frame.get("stdout")) is not str or type(frame.get("stderr")) is not str:return outcome("SDK_CAPTURE_INVALID",unknown=True)
                    stdout=frame["stdout"].encode("utf-8");stderr=frame["stderr"].encode("utf-8")
                    if len(stdout)>self.max_output_bytes or len(stderr)>self.max_output_bytes:return outcome("SDK_CAPTURE_LIMIT",unknown=True)
                    self.last_guest_stdout=frame["stdout"];self.last_guest_stderr=frame["stderr"]
                    process.stdin.close();process.wait(timeout=max(.1,deadline-time.monotonic()))
                    reader.join(timeout=1);stderr_reader.join(timeout=1)
                    self.last_exit_code=process.returncode
                    payload=frame["stdout"]+(("\nstderr:\n"+frame["stderr"]) if frame["stderr"] else "")
                    # The guest controls this JSON and runs in this interpreter. Its claims are
                    # presentation content only; they cannot complete the Core effect.
                    return outcome(payload,failed=process.returncode!=0,unknown=True,complete=False)
                else:return outcome("SDK_FRAME_MALFORMED",unknown=True)
            return outcome("SDK_PROCESS_DEADLINE",unknown=True)
        except Exception as exc:return outcome("SDK_PROCESS_UNKNOWN:"+type(exc).__name__,unknown=True)
        finally:
            tree.reclaim()
            for capture_thread in (reader,stderr_reader):
                if capture_thread is not None:capture_thread.join(timeout=1)
            self.tree=None
